//! A scan's steps and the changes that end its authority, run at once
//! against a real PostgreSQL (16 and 17) under the writer's own role. The
//! interleavings are forced, not hoped for: a step is held inside its
//! transaction (its judge waits) while a change runs, or a change is held
//! open while a step runs, and the database itself is asked who is waiting.
//! Whichever commits first decides; a publication never depends on authority
//! a change committed before it had already ended (ADR-113 §9). Every row is
//! synthetic.

// Each test is one scenario, read top to bottom.
#![allow(clippy::too_many_lines)]

use std::sync::mpsc;
use std::time::Duration;

use nv_authority::asset::{Action, Stage};
use nv_authority::connection::{
    ConnectionState, ProviderEvent, ScanFacts, ScanVerdict, effect, issuer_id, judge_scan,
};
use nv_authority::site::{Policy, SiteKind};
use nv_authority_pg::assets::{AssetStore, Authorised, Observation, Refused, RepositoryFacts};
use nv_authority_pg::findings::Decide;
use nv_authority_pg::inventory::{Component, Inventoried};
use nv_authority_pg::scans::{
    Admitted, Batch, Budget, Counted, Delivered, Ending, Finding, LIVE_SCANS_PER_WORKSPACE,
    Listing, Progress, RETRY_BACKOFF_SECONDS, RUNNING_SCANS, Reserve, ScanView, Step, TreeFile,
    Verdict,
};
use nv_authority_pg::schema::{SCHEMA, SCHEMA_DIGESTS};
use nv_authority_pg::{AuthorityStore, Limits, StoreError};
use sha2::{Digest, Sha256};
use sqlx::Connection;
use sqlx::postgres::PgConnection;

mod common;

use common::{
    ASSET_WRITES, Account, Failure, Outcome, PATIENT, Scratch, account, at_least_waiting,
    someone_waits,
};

const APP: u64 = 42;
const CORRELATION: &str = "test:race";
const COMMIT: &str = "1111111111111111111111111111111111111111";
const RULESET: &str = "abababababababababababababababababababababababababababababababab";
const BLOB: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
/// A lease that lapsed long enough ago that a first attempt's retry backoff
/// (`RETRY_BACKOFF_SECONDS`, 30 s per attempt made) has passed: the scan may
/// be claimed again at once. A lapse just now is not re-claimable until the
/// backoff ends (`a_lapsed_attempt_waits_out_its_backoff`).
const LAPSED_PAST_BACKOFF: &str = "UPDATE nv_code_scans SET lease_expires_at = clock_timestamp() - interval '31 seconds' WHERE scan_id = $1::uuid";

fn fail<E: std::fmt::Debug>(error: E) -> Failure {
    format!("{error:?}").into()
}

async fn writer(scratch: &mut Scratch, limits: Limits) -> Result<AssetStore, Failure> {
    let address = scratch.role(&ASSET_WRITES).await?;
    let store = AssetStore::connect_lazy_in(&address, "public", limits).map_err(fail)?;
    store.verify_role().await.map_err(fail)?;
    store
        .register_issuer(APP, "nebulavisory-dev")
        .await
        .map_err(fail)?;
    Ok(store)
}

/// The control plane's own judgement of a step (`nv-control-plane` `verdict`).
fn verdict(step: &Step, stage: Stage, action: Action) -> Verdict {
    let issuer = issuer_id(APP);
    let facts = ScanFacts {
        stage,
        action,
        workspace_id: &step.workspace_id,
        asset_id: &step.asset_id,
        requester: &step.requested_by,
        role: step.role.as_deref(),
        authority: step.authority.as_ref().map(|found| &found.grant),
        current_epoch: step
            .authority
            .as_ref()
            .map_or(0, |found| found.current_epoch),
        admitted_authority: &step.authority_id,
        admitted_epoch: step.authority_epoch,
        cancel_requested: step.cancel_requested,
        out_of_time: step.out_of_time,
        issuer: &issuer,
        now: step.now,
    };
    match judge_scan(&facts) {
        ScanVerdict::Go => Verdict::Go,
        ScanVerdict::Cancelled => Verdict::Stop(Ending::Cancelled, "cancelled"),
        ScanVerdict::OutOfTime => Verdict::Stop(Ending::Failed, "time_budget"),
        ScanVerdict::Fenced(reason) => Verdict::Stop(Ending::Fenced, reason),
    }
}

fn publishing(step: &Step) -> Verdict {
    verdict(step, Stage::PrePublication, Action::Publish)
}

/// A scan of its own account and installation, claimed, its tree recorded:
/// ready to publish.
struct Ready {
    owner: Account,
    asset: String,
    connection: String,
    installation: u64,
    scan: String,
    lease: String,
}

async fn ready(store: &AssetStore, scratch: &Scratch, installation: u64) -> Result<Ready, Failure> {
    let (alice, connection) = bound(store, scratch, installation, &[101, 102]).await?;
    scan_of(store, alice, connection, installation, 101).await
}

/// An account of its own with the installation bound, listing `repositories`
/// (`octo-<installation>/repo-<id>`), none selected yet.
async fn bound(
    store: &AssetStore,
    scratch: &Scratch,
    installation: u64,
    repositories: &[u64],
) -> Result<(Account, String), Failure> {
    let mut owner = scratch.owner().await?;
    let alice = account(&mut owner).await?;
    owner.close().await?;
    let issuer = issuer_id(APP);
    let seen = Observation {
        installation_id: installation,
        account_id: 900_u64.saturating_add(installation),
        account_login: format!("octo-{installation}"),
        account_kind: "user",
        repository_selection: "selected",
        permissions: r#"{"contents": "read", "metadata": "read"}"#.to_owned(),
        state: ConnectionState::Verified,
        reason: "verified",
        provider_user: Some(900_u64.saturating_add(installation)),
        repositories: Some(
            repositories
                .iter()
                .map(|id| RepositoryFacts {
                    provider_repository_id: *id,
                    full_name: format!("octo-{installation}/repo-{id}"),
                    default_branch: "main".to_owned(),
                    private: true,
                })
                .collect(),
        ),
        source: "connect",
    };
    let expected = store
        .binding_revision(&alice.principal, &alice.workspace, &issuer, installation)
        .await
        .map_err(fail)?
        .map_err(fail)?;
    let connection = store
        .bind(
            &alice.principal,
            &alice.workspace,
            &issuer,
            expected,
            seen,
            CORRELATION,
        )
        .await
        .map_err(fail)?
        .map_err(fail)?;
    Ok((alice, connection))
}

/// A scan of the connection's repository `repository`, selected, queued,
/// claimed, its tree recorded.
async fn scan_of(
    store: &AssetStore,
    alice: Account,
    connection: String,
    installation: u64,
    repository: u64,
) -> Result<Ready, Failure> {
    let budget = Budget {
        files: 10,
        bytes: 10_000,
        seconds: 600,
        attempts: 3,
    };
    let files = vec![TreeFile {
        path: "a.js".to_owned(),
        kind: "blob".to_owned(),
        sha: Some(BLOB.to_owned()),
        size: Some(6),
    }];
    scan_with(
        store,
        alice,
        connection,
        (installation, repository),
        budget,
        files,
    )
    .await
}

/// [`scan_of`] under this budget, with this tree.
async fn scan_with(
    store: &AssetStore,
    alice: Account,
    connection: String,
    (installation, repository): (u64, u64),
    budget: Budget,
    files: Vec<TreeFile>,
) -> Result<Ready, Failure> {
    let named = format!("octo-{installation}/repo-{repository}");
    let asset = store
        .overview(&alice.principal, &alice.workspace)
        .await
        .map_err(fail)?
        .map_err(fail)?
        .repositories
        .iter()
        .find(|one| one.full_name == named)
        .ok_or("the repository")?
        .asset_id
        .clone();
    store
        .select(&alice.principal, &alice.workspace, &asset, CORRELATION)
        .await
        .map_err(fail)?
        .map_err(fail)?;
    let found = store
        .authority(
            Some((&alice.principal, &alice.workspace)),
            &alice.workspace,
            &asset,
        )
        .await
        .map_err(fail)?
        .map_err(fail)?
        .ok_or("an authority")?;
    let key = format!("race-{installation}-{repository}-key");
    let admitted = Admitted {
        asset_id: &asset,
        authority_id: &found.grant.authority_id,
        authority_epoch: found.grant.epoch,
        idempotency_key: &key,
        branch: "main",
        commit_sha: COMMIT,
        asked: std::time::Instant::now(),
        engine_version: "3.0.0",
        ruleset: "uranus-3.0.0",
        budget,
    };
    let judge = |now: Option<&Authorised>| now.map(|_| ()).ok_or("authority_changed");
    let scan = store
        .enqueue_scan(
            &alice.principal,
            &alice.workspace,
            &admitted,
            judge,
            CORRELATION,
        )
        .await
        .map_err(fail)?
        .map_err(fail)?
        .scan_id;
    let lease = format!("lease-{installation}-{repository}-0123456789abcdef0123456789");
    let claimed = store
        .claim_scan("race-test", &lease, 60, RULESET, CORRELATION)
        .await
        .map_err(fail)?
        .ok_or("a claim")?;
    if claimed.scan_id != scan {
        return Err("the claim is the scan just queued".into());
    }
    let listing = Listing {
        files,
        truncated: false,
    };
    let (_, recorded, _) = store
        .record_tree(
            &scan,
            &lease,
            60,
            Some(listing),
            |_| Verdict::Go,
            CORRELATION,
        )
        .await
        .map_err(fail)?
        .map_err(fail)?;
    if recorded != Verdict::Go {
        return Err("the tree is recorded".into());
    }
    Ok(Ready {
        owner: alice,
        asset,
        connection,
        installation,
        scan,
        lease,
    })
}

/// A coverage that claims nothing it did not read.
fn coverage() -> serde_json::Value {
    serde_json::json!({
        "filesInTree": 1, "eligible": 1, "read": 0, "unreadable": 0, "skipped": {},
        "treeTruncated": false, "complete": false, "limits": []
    })
}

async fn publish<J>(store: &AssetStore, ready: &Ready, judge: J) -> Result<Verdict, Failure>
where
    J: FnOnce(&Step) -> Verdict + Send + 'static,
{
    store
        .publish_scan(
            &ready.scan,
            &ready.lease,
            RULESET,
            Vec::new(),
            coverage(),
            judge,
            CORRELATION,
        )
        .await
        .map_err(fail)?
        .map_err(fail)
}

/// A judge that says it was reached, then waits to be let go before it judges.
fn held_judge(
    judge: fn(&Step) -> Verdict,
) -> (
    impl FnOnce(&Step) -> Verdict + Send + 'static,
    mpsc::Receiver<()>,
    mpsc::Sender<()>,
) {
    let (reached, on_reached) = mpsc::channel();
    let (release, on_release) = mpsc::channel::<()>();
    let wrapped = move |step: &Step| {
        let _ = reached.send(());
        // The worker thread waits here: its other work goes to another thread.
        tokio::task::block_in_place(|| {
            let _ = on_release.recv_timeout(Duration::from_secs(20));
        });
        judge(step)
    };
    (wrapped, on_reached, release)
}

async fn arrived(on_reached: mpsc::Receiver<()>) -> Outcome {
    tokio::task::spawn_blocking(move || on_reached.recv_timeout(Duration::from_secs(10)))
        .await
        .map_err(fail)?
        .map_err(|_| "the step reached its judge".into())
}

async fn scan_state(scratch: &Scratch, scan: &str) -> Result<(String, String, i64), Failure> {
    let mut owner = scratch.owner().await?;
    let row: (String, String, i64) = sqlx::query_as(
        "SELECT state, reason, (SELECT count(*) FROM nv_code_scan_findings f WHERE f.scan_id = s.scan_id)
           FROM nv_code_scans s WHERE scan_id = $1::uuid",
    )
    .bind(scan)
    .fetch_one(&mut owner)
    .await?;
    owner.close().await?;
    Ok(row)
}

/// One change that ends a scan's authority, through the path that makes it
/// in production: the asset store for the asset's own changes, the server's
/// directory (here, its statements as the owner) for a principal's standing.
#[derive(Debug, Clone, Copy)]
enum Change {
    Deselect,
    Disconnect,
    Fence,
    Narrowed,
    Suspended,
    Removed,
}

const CHANGES: [Change; 6] = [
    Change::Deselect,
    Change::Disconnect,
    Change::Fence,
    Change::Narrowed,
    Change::Suspended,
    Change::Removed,
];

async fn make(change: Change, store: AssetStore, owner: PgConnection, ready: &Ready) -> Outcome {
    let (p, w) = (ready.owner.principal.clone(), ready.owner.workspace.clone());
    let mut owner = owner;
    match change {
        Change::Deselect => store
            .deselect(&p, &w, &ready.asset, CORRELATION)
            .await
            .map_err(fail)?
            .map_err(fail)?,
        Change::Disconnect => store
            .disconnect(&p, &w, &ready.connection, CORRELATION)
            .await
            .map_err(fail)?
            .map_err(fail)?,
        Change::Fence => store
            .fence(None, &ready.connection, "provider_unreachable", CORRELATION)
            .await
            .map_err(fail)?
            .map_err(fail)?,
        Change::Narrowed => {
            let delivery = format!("race-delivery-{}", ready.installation);
            let applied = store
                .apply_event(
                    &delivery,
                    &issuer_id(APP),
                    "installation_repositories",
                    "removed",
                    Some(ready.installation),
                    &"0".repeat(64),
                    effect(
                        ConnectionState::Verified,
                        &ProviderEvent::RepositoriesRemoved(vec![101]),
                    ),
                    CORRELATION,
                )
                .await
                .map_err(fail)?;
            if !matches!(
                applied,
                nv_authority_pg::assets::EventOutcome::Applied { .. }
            ) {
                return Err("the event applied".into());
            }
        }
        Change::Suspended => {
            sqlx::query("UPDATE nv_identity_principals SET status = 'suspended' WHERE principal_id = $1::uuid")
                .bind(&p)
                .execute(&mut owner)
                .await?;
        }
        Change::Removed => {
            sqlx::query("DELETE FROM nv_account_workspace_members WHERE workspace_id = $1::uuid AND principal_id = $2::uuid")
                .bind(&w)
                .bind(&p)
                .execute(&mut owner)
                .await?;
        }
    }
    owner.close().await?;
    Ok(())
}

/// A publication that read the authority first holds it until it commits: a
/// change that comes while it is between its read and its commit waits, and
/// lands after it. The publication stands; it is not called unauthorised.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_change_waits_for_a_publication_that_read_first() -> Outcome {
    let mut scratch = Scratch::new().await?;
    let store = writer(&mut scratch, PATIENT).await?;
    for (installation, change) in (200_u64..).zip(CHANGES) {
        let ready = ready(&store, &scratch, installation).await?;
        let (judge, on_reached, release) = held_judge(publishing);
        let publication = {
            let (store, scan, lease) = (store.clone(), ready.scan.clone(), ready.lease.clone());
            tokio::spawn(async move {
                store
                    .publish_scan(
                        &scan,
                        &lease,
                        RULESET,
                        Vec::new(),
                        coverage(),
                        judge,
                        CORRELATION,
                    )
                    .await
            })
        };
        arrived(on_reached).await?;
        let owner = scratch.owner().await?;
        let changing = {
            let store = store.clone();
            let held = Ready {
                owner: ready.owner.clone(),
                asset: ready.asset.clone(),
                connection: ready.connection.clone(),
                installation: ready.installation,
                scan: String::new(),
                lease: String::new(),
            };
            tokio::spawn(async move {
                make(change, store, owner, &held)
                    .await
                    .map_err(|e| e.to_string())
            })
        };
        let waited = someone_waits(&scratch).await?;
        let early = changing.is_finished();
        release
            .send(())
            .map_err(|_| format!("{change:?}: the publication was still held in its judge"))?;
        let published = publication
            .await
            .map_err(fail)?
            .map_err(fail)?
            .map_err(fail)?;
        changing.await.map_err(fail)?.map_err(fail)?;
        assert!(
            waited && !early,
            "{change:?}: the change waited for the publication that read first (waited {waited}, landed early {early})"
        );
        assert_eq!(
            published,
            Verdict::Go,
            "{change:?}: the publication that read first stands"
        );
        let (state, _, _) = scan_state(&scratch, &ready.scan).await?;
        assert_eq!(state, "succeeded", "{change:?}");
    }
    scratch.drop().await
}

/// A change that wrote first is read by the publication: the publication
/// waits for its commit, then reads what it left, and publishes nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_publication_waits_for_a_change_that_wrote_first() -> Outcome {
    let mut scratch = Scratch::new().await?;
    let store = writer(&mut scratch, PATIENT).await?;
    // Each change as its own statements, held open in one transaction.
    let statements = |change: Change| -> Vec<&'static str> {
        match change {
            Change::Deselect => vec![
                "UPDATE nv_asset_grants SET state = 'revoked', revoked_at = now(), revoked_reason = 'deselected' WHERE asset_id = $1::uuid AND state = 'verified'",
            ],
            Change::Disconnect => vec![
                "UPDATE nv_asset_connections SET state = 'revoked', reason = 'disconnected', epoch = epoch + 1, revision = revision + 1 WHERE connection_id = $2::uuid",
                "UPDATE nv_asset_grants SET state = 'revoked', revoked_at = now(), revoked_reason = 'disconnected' WHERE asset_id = $1::uuid AND state = 'verified'",
            ],
            Change::Fence => vec![
                "UPDATE nv_asset_connections SET state = 'stale', reason = 'provider_unreachable', epoch = epoch + 1, revision = revision + 1 WHERE connection_id = $2::uuid",
            ],
            Change::Narrowed => vec![
                "SELECT 1 FROM nv_asset_connections WHERE connection_id = $2::uuid FOR UPDATE",
                "UPDATE nv_asset_repositories SET presence = 'removed' WHERE asset_id = $1::uuid",
                "UPDATE nv_asset_grants SET state = 'revoked', revoked_at = now(), revoked_reason = 'provider_removed' WHERE asset_id = $1::uuid AND state = 'verified'",
            ],
            Change::Suspended => vec![
                "UPDATE nv_identity_principals SET status = 'suspended' WHERE principal_id = $3::uuid",
            ],
            Change::Removed => {
                vec!["DELETE FROM nv_account_workspace_members WHERE principal_id = $3::uuid"]
            }
        }
    };
    for (installation, change) in (300_u64..).zip(CHANGES) {
        let ready = ready(&store, &scratch, installation).await?;
        let mut owner = scratch.owner().await?;
        sqlx::raw_sql("BEGIN").execute(&mut owner).await?;
        for statement in statements(change) {
            sqlx::query(statement)
                .bind(&ready.asset)
                .bind(&ready.connection)
                .bind(&ready.owner.principal)
                .execute(&mut owner)
                .await?;
        }
        let publication = {
            let (store, scan, lease) = (store.clone(), ready.scan.clone(), ready.lease.clone());
            tokio::spawn(async move {
                store
                    .publish_scan(
                        &scan,
                        &lease,
                        RULESET,
                        Vec::new(),
                        coverage(),
                        publishing,
                        CORRELATION,
                    )
                    .await
            })
        };
        let waited = someone_waits(&scratch).await?;
        let early = publication.is_finished();
        sqlx::raw_sql("COMMIT").execute(&mut owner).await?;
        owner.close().await?;
        let published = publication
            .await
            .map_err(fail)?
            .map_err(fail)?
            .map_err(fail)?;
        assert!(
            waited && !early,
            "{change:?}: the publication waited for the change that wrote first (waited {waited}, answered early {early})"
        );
        assert!(
            matches!(published, Verdict::Stop(Ending::Fenced, _)),
            "{change:?}: the publication read what the change left, and stopped ({published:?})"
        );
        let (state, _, findings) = scan_state(&scratch, &ready.scan).await?;
        assert_eq!((state.as_str(), findings), ("fenced", 0), "{change:?}");
    }
    scratch.drop().await
}

/// A step that waited reads the clock after the wait: a lease that lapsed
/// while it waited is not renewed by it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_step_reads_the_clock_after_it_waits() -> Outcome {
    let mut scratch = Scratch::new().await?;
    let store = writer(&mut scratch, PATIENT).await?;
    let ready = ready(&store, &scratch, 400).await?;
    let mut owner = scratch.owner().await?;
    sqlx::query("UPDATE nv_code_scans SET lease_expires_at = clock_timestamp() + interval '2 seconds' WHERE scan_id = $1::uuid")
        .bind(&ready.scan)
        .execute(&mut owner)
        .await?;
    sqlx::raw_sql("BEGIN").execute(&mut owner).await?;
    sqlx::query("SELECT 1 FROM nv_code_scans WHERE scan_id = $1::uuid FOR UPDATE")
        .bind(&ready.scan)
        .execute(&mut owner)
        .await?;
    let stepping = {
        let (store, scan, lease) = (store.clone(), ready.scan.clone(), ready.lease.clone());
        tokio::spawn(async move {
            store
                .step(
                    &scan,
                    &lease,
                    60,
                    |step| verdict(step, Stage::PreAction, Action::RunAnalysis),
                    CORRELATION,
                )
                .await
        })
    };
    assert!(someone_waits(&scratch).await?, "the step waits on the scan");
    tokio::time::sleep(Duration::from_secs(3)).await;
    sqlx::raw_sql("COMMIT").execute(&mut owner).await?;
    owner.close().await?;
    let stepped = stepping.await.map_err(fail)?.map_err(fail)?;
    assert!(
        stepped.is_err(),
        "a lease that lapsed while the step waited holds nothing ({:?})",
        stepped.map(|(_, verdict)| verdict)
    );
    scratch.drop().await
}

/// A step that waits past the database's bound on one lock wait fails, and
/// changes nothing; the worker's next step is judged afresh.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_wait_past_the_bound_fails_closed_and_is_retried() -> Outcome {
    let mut scratch = Scratch::new().await?;
    let store = writer(&mut scratch, Limits::DEFAULT).await?;
    let ready = ready(&store, &scratch, 500).await?;
    let mut owner = scratch.owner().await?;
    sqlx::raw_sql("BEGIN").execute(&mut owner).await?;
    sqlx::query("SELECT 1 FROM nv_asset_grants WHERE asset_id = $1::uuid FOR UPDATE")
        .bind(&ready.asset)
        .execute(&mut owner)
        .await?;
    sqlx::query(
        "UPDATE nv_identity_principals SET status = 'suspended' WHERE principal_id = $1::uuid",
    )
    .bind(&ready.owner.principal)
    .execute(&mut owner)
    .await?;
    let first = publish(&store, &ready, publishing).await;
    sqlx::raw_sql("ROLLBACK").execute(&mut owner).await?;
    owner.close().await?;
    assert!(
        matches!(first.as_ref().map_err(ToString::to_string), Err(text) if text.contains("TimedOut")),
        "a publication held past the bound fails ({first:?})"
    );
    let (state, _, findings) = scan_state(&scratch, &ready.scan).await?;
    assert_eq!(
        (state.as_str(), findings),
        ("running", 0),
        "nothing changed"
    );
    assert_eq!(
        publish(&store, &ready, publishing).await?,
        Verdict::Go,
        "the retry is judged afresh"
    );
    scratch.drop().await
}

/// Steps of many scans and the changes that end them, all at once, many
/// times: every call answers (no deadlock, no lock wait past the bound), and
/// every scan ends one way or the other.
#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn steps_and_changes_at_once_never_deadlock() -> Outcome {
    let mut scratch = Scratch::new().await?;
    let store = writer(&mut scratch, Limits::DEFAULT).await?;
    for (installation, change) in (600_u64..).zip(CHANGES.iter().cycle().take(18)) {
        let ready = ready(&store, &scratch, installation).await?;
        let owner = scratch.owner().await?;
        let stepping = {
            let (store, scan, lease) = (store.clone(), ready.scan.clone(), ready.lease.clone());
            tokio::spawn(async move {
                for _ in 0..3 {
                    match store
                        .step(
                            &scan,
                            &lease,
                            60,
                            |step| verdict(step, Stage::PreAction, Action::ReadContent),
                            CORRELATION,
                        )
                        .await
                    {
                        Ok(Ok((_, Verdict::Go))) => {}
                        Ok(_) => return Ok::<bool, StoreError>(false),
                        Err(error) => return Err(error),
                    }
                }
                Ok(true)
            })
        };
        let publishing_at_once = {
            let (store, scan, lease) = (store.clone(), ready.scan.clone(), ready.lease.clone());
            tokio::spawn(async move {
                store
                    .publish_scan(
                        &scan,
                        &lease,
                        RULESET,
                        Vec::new(),
                        coverage(),
                        publishing,
                        CORRELATION,
                    )
                    .await
            })
        };
        make(*change, store.clone(), owner, &ready).await?;
        let stepped = stepping.await.map_err(fail)?;
        let published = publishing_at_once.await.map_err(fail)?;
        assert!(
            stepped.is_ok(),
            "{change:?}: every step answered ({stepped:?})"
        );
        assert!(
            published.is_ok(),
            "{change:?}: the publication answered ({published:?})"
        );
        let (state, _, _) = scan_state(&scratch, &ready.scan).await?;
        assert!(
            ["succeeded", "fenced"].contains(&state.as_str()),
            "{change:?}: the scan ended one way or the other ({state})"
        );
    }
    scratch.drop().await
}

fn reading(step: &Step) -> Verdict {
    verdict(step, Stage::PreAction, Action::ReadContent)
}

/// What the broker recorded of a blob and of the scan's counts.
async fn delivery(
    scratch: &Scratch,
    scan: &str,
) -> Result<(Option<String>, bool, i64, i64, i64, i64), Failure> {
    let mut owner = scratch.owner().await?;
    let row: (Option<String>, bool, i64, i64, i64, i64) = sqlx::query_as(
        "SELECT f.delivery, f.served, s.files_served::int8, s.bytes_served, s.files_released::int8, s.bytes_released
           FROM nv_code_scans s JOIN nv_code_scan_files f ON f.scan_id = s.scan_id AND f.blob_sha = $2
          WHERE s.scan_id = $1::uuid",
    )
    .bind(scan)
    .bind(BLOB)
    .fetch_one(&mut owner)
    .await?;
    owner.close().await?;
    Ok(row)
}

#[derive(Debug, Clone, Copy)]
enum Meanwhile {
    Cancelled,
    Deselected,
    Suspended,
    LeaseTaken,
}

/// The broker's release is judged again after GitHub answered: a
/// cancellation, a revocation, a suspension or a lease taken over while the
/// read was in flight keeps the text. The reservation stays charged; nothing
/// is counted released; the path says it was never answered.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_release_is_judged_again_after_the_answer() -> Outcome {
    let mut scratch = Scratch::new().await?;
    let store = writer(&mut scratch, PATIENT).await?;
    for (installation, meanwhile) in (700_u64..).zip([
        Meanwhile::Cancelled,
        Meanwhile::Deselected,
        Meanwhile::Suspended,
        Meanwhile::LeaseTaken,
    ]) {
        let ready = ready(&store, &scratch, installation).await?;
        let (_, reserved, _) = store
            .reserve_blob(
                &ready.scan,
                &ready.lease,
                60,
                BLOB,
                1024,
                reading,
                CORRELATION,
            )
            .await
            .map_err(fail)?
            .map_err(fail)?;
        assert_eq!(reserved, Verdict::Go, "{meanwhile:?}");
        // While GitHub is asked: no transaction is open, so the change lands.
        let (p, w) = (&ready.owner.principal, &ready.owner.workspace);
        let mut owner = scratch.owner().await?;
        match meanwhile {
            Meanwhile::Cancelled => {
                store
                    .cancel_scan(p, w, &ready.scan, CORRELATION)
                    .await
                    .map_err(fail)?
                    .map_err(fail)?;
            }
            Meanwhile::Deselected => {
                store
                    .deselect(p, w, &ready.asset, CORRELATION)
                    .await
                    .map_err(fail)?
                    .map_err(fail)?;
            }
            Meanwhile::Suspended => {
                sqlx::query("UPDATE nv_identity_principals SET status = 'suspended' WHERE principal_id = $1::uuid")
                    .bind(p)
                    .execute(&mut owner)
                    .await?;
            }
            Meanwhile::LeaseTaken => {
                sqlx::query(LAPSED_PAST_BACKOFF)
                    .bind(&ready.scan)
                    .execute(&mut owner)
                    .await?;
                let taken = store
                    .claim_scan(
                        "race-other",
                        "lease-other-0123456789abcdef0123456789",
                        60,
                        RULESET,
                        CORRELATION,
                    )
                    .await
                    .map_err(fail)?
                    .ok_or("the lapsed scan is claimed again")?;
                assert_eq!(taken.scan_id, ready.scan);
            }
        }
        owner.close().await?;
        let answered = store
            .release_blob(
                &ready.scan,
                &ready.lease,
                60,
                BLOB,
                Delivered::Text(6, 1),
                reading,
                CORRELATION,
            )
            .await
            .map_err(fail)?;
        match meanwhile {
            Meanwhile::LeaseTaken => assert!(answered.is_err(), "the old lease releases nothing"),
            Meanwhile::Cancelled => assert!(
                matches!(
                    answered,
                    Ok((_, Verdict::Stop(Ending::Cancelled, _), false))
                ),
                "{meanwhile:?}: {answered:?}"
            ),
            _ => assert!(
                matches!(answered, Ok((_, Verdict::Stop(Ending::Fenced, _), false))),
                "{meanwhile:?}: {answered:?}"
            ),
        }
        let (answer, served, files, bytes, released, released_bytes) =
            delivery(&scratch, &ready.scan).await?;
        assert_eq!(
            (answer, served, files, bytes, released, released_bytes),
            (None, true, 1, 6, 0, 0),
            "{meanwhile:?}: charged, never released"
        );
    }
    scratch.drop().await
}

/// A release of a blob this scan never reserved ends the scan; text of
/// another size than listed is not released; a repeated read is charged and
/// released again, the file once.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_release_is_only_of_what_was_reserved_and_listed() -> Outcome {
    let mut scratch = Scratch::new().await?;
    let store = writer(&mut scratch, PATIENT).await?;
    let ready_a = ready(&store, &scratch, 800).await?;
    let unreserved = store
        .release_blob(
            &ready_a.scan,
            &ready_a.lease,
            60,
            BLOB,
            Delivered::Text(6, 1),
            reading,
            CORRELATION,
        )
        .await
        .map_err(fail)?
        .map_err(fail)?;
    assert_eq!(
        unreserved.1,
        Verdict::Stop(Ending::Failed, "release_unreserved")
    );
    assert!(!unreserved.2);
    assert_eq!(
        scan_state(&scratch, &ready_a.scan).await?.1,
        "release_unreserved"
    );

    let ready_b = ready(&store, &scratch, 801).await?;
    let take = |delivered: Delivered| {
        let (store, scan, lease) = (store.clone(), ready_b.scan.clone(), ready_b.lease.clone());
        async move {
            store
                .reserve_blob(&scan, &lease, 60, BLOB, 1024, reading, CORRELATION)
                .await
                .map_err(fail)?
                .map_err(fail)?;
            let (_, verdict, released) = store
                .release_blob(&scan, &lease, 60, BLOB, delivered, reading, CORRELATION)
                .await
                .map_err(fail)?
                .map_err(fail)?;
            Ok::<_, Failure>((verdict, released))
        }
    };
    assert_eq!(
        take(Delivered::Text(5, 1)).await?,
        (Verdict::Go, false),
        "another size is not the blob listed"
    );
    assert_eq!(
        delivery(&scratch, &ready_b.scan).await?,
        (Some("unavailable".to_owned()), true, 1, 6, 0, 0)
    );
    assert_eq!(take(Delivered::Text(6, 1)).await?, (Verdict::Go, true));
    assert_eq!(
        take(Delivered::Text(6, 1)).await?,
        (Verdict::Go, true),
        "read again"
    );
    assert_eq!(take(Delivered::Unavailable).await?, (Verdict::Go, false));
    assert_eq!(
        delivery(&scratch, &ready_b.scan).await?,
        (Some("released".to_owned()), true, 1, 24, 1, 12),
        "four reads charged, two released, one file; a released file stays released"
    );
    scratch.drop().await
}

/// Reservations at once are counted one after another: two reads where the
/// budget holds one grant one and end the scan on the other.
#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn reservations_at_once_hold_the_budget() -> Outcome {
    let mut scratch = Scratch::new().await?;
    let store = writer(&mut scratch, PATIENT).await?;
    let ready = ready(&store, &scratch, 900).await?;
    let mut owner = scratch.owner().await?;
    // A budget of ten bytes: one six-byte read, not two.
    sqlx::query("UPDATE nv_code_scans SET budget_bytes = 10 WHERE scan_id = $1::uuid")
        .bind(&ready.scan)
        .execute(&mut owner)
        .await?;
    owner.close().await?;
    let reserve = || {
        let (store, scan, lease) = (store.clone(), ready.scan.clone(), ready.lease.clone());
        tokio::spawn(async move {
            store
                .reserve_blob(&scan, &lease, 60, BLOB, 1024, reading, CORRELATION)
                .await
        })
    };
    let (first, second) = tokio::join!(reserve(), reserve());
    let answers = [
        first.map_err(fail)?.map_err(fail)?,
        second.map_err(fail)?.map_err(fail)?,
    ];
    let granted = answers
        .iter()
        .filter(|answer| matches!(answer, Ok((_, Verdict::Go, Some(Reserve::Granted)))))
        .count();
    let exceeded = answers
        .iter()
        .filter(|answer| {
            matches!(
                answer,
                Ok((_, Verdict::Stop(Ending::Failed, "budget_exceeded"), _))
            )
        })
        .count();
    let lapsed = answers.iter().filter(|answer| answer.is_err()).count();
    assert_eq!(granted, 1, "one read within the budget ({answers:?})");
    assert_eq!(
        exceeded.saturating_add(lapsed),
        1,
        "the other ends the scan, or finds it ended"
    );
    let (state, reason, _) = scan_state(&scratch, &ready.scan).await?;
    assert_eq!(
        (state.as_str(), reason.as_str()),
        ("failed", "budget_exceeded")
    );
    let (_, _, files, bytes, _, _) = delivery(&scratch, &ready.scan).await?;
    assert_eq!((files, bytes), (1, 6), "the charge never passed the budget");
    scratch.drop().await
}

/// Every judged step of a worker holds what it read until it commits: a
/// revocation waits for each of them as it waits for a publication.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn every_judged_step_holds_what_it_read() -> Outcome {
    let mut scratch = Scratch::new().await?;
    let store = writer(&mut scratch, PATIENT).await?;
    for (installation, path) in (1000_u64..).zip(["heartbeat", "tree", "reserve", "release"]) {
        let ready = ready(&store, &scratch, installation).await?;
        if path == "release" {
            store
                .reserve_blob(
                    &ready.scan,
                    &ready.lease,
                    60,
                    BLOB,
                    1024,
                    reading,
                    CORRELATION,
                )
                .await
                .map_err(fail)?
                .map_err(fail)?;
        }
        let (judge, on_reached, release) = held_judge(reading);
        let stepping = {
            let (store, scan, lease) = (store.clone(), ready.scan.clone(), ready.lease.clone());
            tokio::spawn(async move {
                let answer = match path {
                    "heartbeat" => store
                        .step(&scan, &lease, 60, judge, CORRELATION)
                        .await
                        .map(|r| r.map(|(_, v)| v)),
                    "tree" => store
                        .record_tree(&scan, &lease, 60, None, judge, CORRELATION)
                        .await
                        .map(|r| r.map(|(_, v, _)| v)),
                    "reserve" => store
                        .reserve_blob(&scan, &lease, 60, BLOB, 1024, judge, CORRELATION)
                        .await
                        .map(|r| r.map(|(_, v, _)| v)),
                    _ => store
                        .release_blob(
                            &scan,
                            &lease,
                            60,
                            BLOB,
                            Delivered::Text(6, 1),
                            judge,
                            CORRELATION,
                        )
                        .await
                        .map(|r| r.map(|(_, v, _)| v)),
                };
                answer.map_err(|e| format!("{e:?}"))
            })
        };
        arrived(on_reached).await?;
        let deselecting = {
            let (store, p, w, asset) = (
                store.clone(),
                ready.owner.principal.clone(),
                ready.owner.workspace.clone(),
                ready.asset.clone(),
            );
            tokio::spawn(async move {
                store
                    .deselect(&p, &w, &asset, CORRELATION)
                    .await
                    .map_err(|e| format!("{e:?}"))
            })
        };
        let waited = someone_waits(&scratch).await?;
        let early = deselecting.is_finished();
        release
            .send(())
            .map_err(|_| format!("{path}: the step was still held in its judge"))?;
        let stepped = stepping.await.map_err(fail)?.map_err(fail)?.map_err(fail)?;
        deselecting
            .await
            .map_err(fail)?
            .map_err(fail)?
            .map_err(fail)?;
        assert!(
            waited && !early,
            "{path}: the revocation waited (waited {waited}, landed early {early})"
        );
        assert_eq!(
            stepped,
            Verdict::Go,
            "{path}: the step that read first stands"
        );
    }
    scratch.drop().await
}

/// Admission is held the same way: a revocation that wrote first is read by
/// the request (it waits, then refuses); nothing is queued.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_admission_waits_for_a_revocation_that_wrote_first() -> Outcome {
    let mut scratch = Scratch::new().await?;
    let store = writer(&mut scratch, PATIENT).await?;
    let first = ready(&store, &scratch, 1100).await?;
    // The first scan ends, so the asset may be asked for again.
    assert_eq!(publish(&store, &first, publishing).await?, Verdict::Go);
    let found = store
        .authority(
            Some((&first.owner.principal, &first.owner.workspace)),
            &first.owner.workspace,
            &first.asset,
        )
        .await
        .map_err(fail)?
        .map_err(fail)?
        .ok_or("an authority")?;
    let mut owner = scratch.owner().await?;
    sqlx::raw_sql("BEGIN").execute(&mut owner).await?;
    sqlx::query("UPDATE nv_asset_grants SET state = 'revoked', revoked_at = now(), revoked_reason = 'deselected' WHERE asset_id = $1::uuid AND state = 'verified'")
        .bind(&first.asset)
        .execute(&mut owner)
        .await?;
    let asking = {
        let (store, p, w, asset, authority, epoch) = (
            store.clone(),
            first.owner.principal.clone(),
            first.owner.workspace.clone(),
            first.asset.clone(),
            found.grant.authority_id.clone(),
            found.grant.epoch,
        );
        tokio::spawn(async move {
            let admitted = Admitted {
                asset_id: &asset,
                authority_id: &authority,
                authority_epoch: epoch,
                idempotency_key: "race-admission-key",
                branch: "main",
                commit_sha: COMMIT,
                asked: std::time::Instant::now(),
                engine_version: "3.0.0",
                ruleset: "uranus-3.0.0",
                budget: Budget::DEFAULT,
            };
            let judge = |now: Option<&Authorised>| {
                now.filter(|found| !found.grant.revoked)
                    .map(|_| ())
                    .ok_or("authority_changed")
            };
            store
                .enqueue_scan(&p, &w, &admitted, judge, CORRELATION)
                .await
        })
    };
    let waited = someone_waits(&scratch).await?;
    let early = asking.is_finished();
    sqlx::raw_sql("COMMIT").execute(&mut owner).await?;
    owner.close().await?;
    let asked = asking.await.map_err(fail)?.map_err(fail)?;
    assert!(
        waited && !early,
        "the request waited for the revocation (waited {waited}, answered early {early})"
    );
    assert_eq!(asked, Err(Refused::AuthorityChanged));
    let mut owner = scratch.owner().await?;
    let queued: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM nv_code_scans WHERE asset_id = $1::uuid AND state = 'queued'",
    )
    .bind(&first.asset)
    .fetch_one(&mut owner)
    .await?;
    let denied: Vec<String> = sqlx::query_scalar(
        "SELECT reason FROM nv_asset_audit WHERE asset_id = $1::uuid AND stage = 'admission' AND decision = 'deny'",
    )
    .bind(&first.asset)
    .fetch_all(&mut owner)
    .await?;
    owner.close().await?;
    assert_eq!(queued, 0, "nothing queued");
    assert_eq!(
        denied,
        ["authority_changed"],
        "the refused admission is audited"
    );
    scratch.drop().await
}

/// The findings answer is read in one snapshot: a scan that succeeds while it
/// is read is in all of the answer or in none of it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_findings_answer_is_read_in_one_snapshot() -> Outcome {
    let mut scratch = Scratch::new().await?;
    let store = writer(&mut scratch, PATIENT).await?;
    let first = ready(&store, &scratch, 2800).await?;
    // Of the read's statements only the last, the assessment, reads the
    // grants: held here, the read waits there while the scan succeeds.
    let mut owner = scratch.owner().await?;
    sqlx::raw_sql("BEGIN; LOCK TABLE nv_asset_grants IN ACCESS EXCLUSIVE MODE")
        .execute(&mut owner)
        .await?;
    let reading = {
        let (store, p, w, a) = (
            store.clone(),
            first.owner.principal.clone(),
            first.owner.workspace.clone(),
            first.asset.clone(),
        );
        tokio::spawn(async move { store.findings(&p, &w, Some(&a)).await })
    };
    assert!(
        someone_waits(&scratch).await?,
        "the read waits at the assessment"
    );
    sqlx::query(
        "UPDATE nv_code_scans SET state = 'succeeded', reason = 'published', finished_at = now(), coverage = '{}'::jsonb,
                finding_count = 0, lease_owner = NULL, lease_digest = NULL, lease_expires_at = NULL, stage = 'finished'
          WHERE scan_id = $1::uuid",
    )
    .bind(&first.scan)
    .execute(&mut owner)
    .await?;
    sqlx::raw_sql("COMMIT").execute(&mut owner).await?;
    owner.close().await?;
    let standing = reading.await.map_err(fail)?.map_err(fail)?.map_err(fail)?;
    let succeeded = standing
        .assets
        .first()
        .map(|asset| asset.latest_succeeded.is_some());
    assert_eq!(
        (standing.assets_scanned, succeeded),
        (0, Some(false)),
        "no asset scanned, and none has a succeeded scan"
    );
    scratch.drop().await
}

/// A revocation waiting for one scan's step is not overtaken by another
/// scan's step under the same installation: the later step queues behind it
/// and reads what it left. (PostgreSQL grants a share lock past a waiting
/// change, so shared steps could hold a revocation off indefinitely.)
#[tokio::test(flavor = "multi_thread", worker_threads = 6)]
async fn a_revocation_is_not_held_off_by_other_scans_steps() -> Outcome {
    let mut scratch = Scratch::new().await?;
    let store = writer(&mut scratch, PATIENT).await?;
    let first = ready(&store, &scratch, 1200).await?;
    let second = scan_of(
        &store,
        first.owner.clone(),
        first.connection.clone(),
        1200,
        102,
    )
    .await?;
    let (judge, on_reached, release) = held_judge(reading);
    let stepping = {
        let (store, scan, lease) = (store.clone(), first.scan.clone(), first.lease.clone());
        tokio::spawn(async move {
            store
                .step(&scan, &lease, 60, judge, CORRELATION)
                .await
                .map_err(|e| format!("{e:?}"))
        })
    };
    arrived(on_reached).await?;
    let fencing = {
        let (store, connection) = (store.clone(), first.connection.clone());
        tokio::spawn(async move {
            store
                .fence(None, &connection, "provider_unreachable", CORRELATION)
                .await
                .map_err(|e| format!("{e:?}"))
        })
    };
    assert!(
        someone_waits(&scratch).await?,
        "the fence waits for the step that read first"
    );
    let later = {
        let (store, scan, lease) = (store.clone(), second.scan.clone(), second.lease.clone());
        tokio::spawn(async move {
            store
                .step(&scan, &lease, 60, reading, CORRELATION)
                .await
                .map_err(|e| format!("{e:?}"))
        })
    };
    let queued = at_least_waiting(&scratch, 2).await?;
    let early = later.is_finished();
    release
        .send(())
        .map_err(|_| "the first step was still held in its judge")?;
    let (_, first_verdict) = stepping.await.map_err(fail)?.map_err(fail)?.map_err(fail)?;
    fencing.await.map_err(fail)?.map_err(fail)?.map_err(fail)?;
    let (_, later_verdict) = later.await.map_err(fail)?.map_err(fail)?.map_err(fail)?;
    assert!(
        queued && !early,
        "the later step queued behind the fence (queued {queued}, answered early {early})"
    );
    assert_eq!(
        first_verdict,
        Verdict::Go,
        "the step that read first stands"
    );
    assert!(
        matches!(later_verdict, Verdict::Stop(Ending::Fenced, _)),
        "the later step read the fence ({later_verdict:?})"
    );
    scratch.drop().await
}

/// What a scan's earlier attempt was released is nothing its next worker
/// read: a publication is held to its own attempt's releases.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_release_is_of_its_attempt() -> Outcome {
    let mut scratch = Scratch::new().await?;
    let store = writer(&mut scratch, PATIENT).await?;
    let first = ready(&store, &scratch, 1300).await?;
    let take = |lease: String| {
        let (store, scan) = (store.clone(), first.scan.clone());
        async move {
            store
                .reserve_blob(&scan, &lease, 60, BLOB, 1024, reading, CORRELATION)
                .await
                .map_err(fail)?
                .map_err(fail)?;
            let (_, _, released) = store
                .release_blob(
                    &scan,
                    &lease,
                    60,
                    BLOB,
                    Delivered::Text(6, 1),
                    reading,
                    CORRELATION,
                )
                .await
                .map_err(fail)?
                .map_err(fail)?;
            Ok::<bool, Failure>(released)
        }
    };
    assert!(
        take(first.lease.clone()).await?,
        "released to the first attempt"
    );
    // The first worker goes; its lease lapses and a second claims the scan.
    let mut owner = scratch.owner().await?;
    sqlx::query(LAPSED_PAST_BACKOFF)
        .bind(&first.scan)
        .execute(&mut owner)
        .await?;
    owner.close().await?;
    let lease = "lease-second-attempt-0123456789abcdef0123".to_owned();
    let claimed = store
        .claim_scan("race-second", &lease, 60, RULESET, CORRELATION)
        .await
        .map_err(fail)?
        .ok_or("the scan claimed again")?;
    assert_eq!(claimed.scan_id, first.scan);
    let claim = |read: u64| {
        serde_json::json!({
            "filesInTree": 1, "eligible": 1, "read": read, "unreadable": 0, "skipped": {},
            "treeTruncated": false, "complete": false, "limits": []
        })
    };
    let finding = Finding {
        finding_id: "f-attempt".to_owned(),
        rule_id: "SEC-011".to_owned(),
        category: "injection".to_owned(),
        severity: "critical".to_owned(),
        verdict: "confirmed".to_owned(),
        title: "t".to_owned(),
        why: String::new(),
        fix: String::new(),
        path: Some("a.js".to_owned()),
        line: Some(1),

        evidence: None,
        advisories: Vec::new(),
        advisory_binding: None,
    };
    // A copy of the scan to publish against twice: the refusal ends it, so
    // the second worker's own read is tried on a scan of its own below.
    let refused = store
        .publish_scan(
            &first.scan,
            &lease,
            RULESET,
            vec![finding.clone()],
            claim(1),
            publishing,
            CORRELATION,
        )
        .await
        .map_err(fail)?
        .map_err(fail)?;
    assert_eq!(
        refused,
        Verdict::Stop(Ending::Failed, "publication_invalid"),
        "the first attempt's release is not the second's read"
    );
    let mut owner = scratch.owner().await?;
    let why: String = sqlx::query_scalar(
        "SELECT reason FROM nv_asset_audit WHERE job_id = $1::uuid AND decision = 'deny' ORDER BY at DESC LIMIT 1",
    )
    .bind(&first.scan)
    .fetch_one(&mut owner)
    .await?;
    owner.close().await?;
    assert_eq!(why, "finding_line_unreleased");

    // The same, read by the second attempt itself: it stands.
    let other = ready(&store, &scratch, 1301).await?;
    let mut owner = scratch.owner().await?;
    sqlx::query(LAPSED_PAST_BACKOFF)
        .bind(&other.scan)
        .execute(&mut owner)
        .await?;
    owner.close().await?;
    let again = "lease-second-attempt-of-other-0123456789ab".to_owned();
    store
        .claim_scan("race-second", &again, 60, RULESET, CORRELATION)
        .await
        .map_err(fail)?
        .ok_or("the other scan claimed again")?;
    for lease in [&again] {
        store
            .reserve_blob(&other.scan, lease, 60, BLOB, 1024, reading, CORRELATION)
            .await
            .map_err(fail)?
            .map_err(fail)?;
        let (_, _, released) = store
            .release_blob(
                &other.scan,
                lease,
                60,
                BLOB,
                Delivered::Text(6, 1),
                reading,
                CORRELATION,
            )
            .await
            .map_err(fail)?
            .map_err(fail)?;
        assert!(released);
    }
    let stood = store
        .publish_scan(
            &other.scan,
            &again,
            RULESET,
            vec![finding],
            claim(1),
            publishing,
            CORRELATION,
        )
        .await
        .map_err(fail)?
        .map_err(fail)?;
    assert_eq!(
        stood,
        Verdict::Go,
        "the second attempt's own release is its read"
    );
    scratch.drop().await
}

/// Admission reads the requester's standing as it is once the scan is
/// recorded: a suspension that wrote first is read (the request waits, then
/// is refused), and nothing is queued.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_admission_waits_for_a_suspension_that_wrote_first() -> Outcome {
    let mut scratch = Scratch::new().await?;
    let store = writer(&mut scratch, PATIENT).await?;
    let first = ready(&store, &scratch, 1400).await?;
    assert_eq!(publish(&store, &first, publishing).await?, Verdict::Go);
    let found = store
        .authority(
            Some((&first.owner.principal, &first.owner.workspace)),
            &first.owner.workspace,
            &first.asset,
        )
        .await
        .map_err(fail)?
        .map_err(fail)?
        .ok_or("an authority")?;
    let mut owner = scratch.owner().await?;
    sqlx::raw_sql("BEGIN").execute(&mut owner).await?;
    sqlx::query(
        "UPDATE nv_identity_principals SET status = 'suspended' WHERE principal_id = $1::uuid",
    )
    .bind(&first.owner.principal)
    .execute(&mut owner)
    .await?;
    let asking = {
        let (store, p, w, asset, authority, epoch) = (
            store.clone(),
            first.owner.principal.clone(),
            first.owner.workspace.clone(),
            first.asset.clone(),
            found.grant.authority_id.clone(),
            found.grant.epoch,
        );
        tokio::spawn(async move {
            let admitted = Admitted {
                asset_id: &asset,
                authority_id: &authority,
                authority_epoch: epoch,
                idempotency_key: "race-suspended-key",
                branch: "main",
                commit_sha: COMMIT,
                asked: std::time::Instant::now(),
                engine_version: "3.0.0",
                ruleset: "uranus-3.0.0",
                budget: Budget::DEFAULT,
            };
            let judge = |now: Option<&Authorised>| now.map(|_| ()).ok_or("authority_changed");
            store
                .enqueue_scan(&p, &w, &admitted, judge, CORRELATION)
                .await
        })
    };
    let waited = someone_waits(&scratch).await?;
    let early = asking.is_finished();
    sqlx::raw_sql("COMMIT").execute(&mut owner).await?;
    owner.close().await?;
    let asked = asking.await.map_err(fail)?.map_err(fail)?;
    assert!(
        waited && !early,
        "the request waited for the suspension (waited {waited}, answered early {early})"
    );
    assert_eq!(asked.map(|view| view.scan_id), Err(Refused::NotOwner));
    let mut owner = scratch.owner().await?;
    let queued: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM nv_code_scans WHERE asset_id = $1::uuid AND state = 'queued'",
    )
    .bind(&first.asset)
    .fetch_one(&mut owner)
    .await?;
    owner.close().await?;
    assert_eq!(queued, 0, "nothing queued");
    scratch.drop().await
}

fn running(step: &Step) -> Verdict {
    verdict(step, Stage::PreAction, Action::RunAnalysis)
}

/// The scan's lease, lapsed `ago` seconds before now.
async fn lapse(scratch: &Scratch, scan: &str, ago: u32) -> Outcome {
    let mut owner = scratch.owner().await?;
    sqlx::query("UPDATE nv_code_scans SET lease_expires_at = clock_timestamp() - make_interval(secs => $2) WHERE scan_id = $1::uuid")
        .bind(scan)
        .bind(f64::from(ago))
        .execute(&mut owner)
        .await?;
    owner.close().await?;
    Ok(())
}

/// The scan's latest attempt, claimed `seconds` before its lease ends.
async fn held_for(scratch: &Scratch, scan: &str, seconds: u32) -> Outcome {
    let mut owner = scratch.owner().await?;
    sqlx::query("UPDATE nv_code_scans SET claimed_at = lease_expires_at - make_interval(secs => $2) WHERE scan_id = $1::uuid")
        .bind(scan)
        .bind(f64::from(seconds))
        .execute(&mut owner)
        .await?;
    owner.close().await?;
    Ok(())
}

/// The scan's attempts, lapses and endings in the audit, oldest first, each
/// with the stage the scan had reached.
async fn trail(scratch: &Scratch, scan: &str) -> Result<Vec<(String, Option<String>)>, Failure> {
    let mut owner = scratch.owner().await?;
    let rows: Vec<(String, Option<String>)> = sqlx::query_as(
        "SELECT reason, scan_stage FROM nv_asset_audit
          WHERE job_id = $1::uuid AND stage = 'scan' AND decision = 'record'
            AND reason IN ('attempt_started', 'lease_lapsed', 'attempts_spent', 'cancelled')
          ORDER BY at, audit_id",
    )
    .bind(scan)
    .fetch_all(&mut owner)
    .await?;
    owner.close().await?;
    Ok(rows)
}

fn said(pairs: &[(&str, &str)]) -> Vec<(String, Option<String>)> {
    pairs
        .iter()
        .map(|(reason, stage)| ((*reason).to_owned(), Some((*stage).to_owned())))
        .collect()
}

/// When the findings answer says the asset's latest scan may be claimed again.
async fn latest_retry(store: &AssetStore, ready: &Ready) -> Result<Option<String>, Failure> {
    Ok(latest(store, ready).await?.retry_at)
}

/// The asset's latest scan, as the findings answer gives it.
async fn latest(
    store: &AssetStore,
    ready: &Ready,
) -> Result<nv_authority_pg::findings::ScanRecord, Failure> {
    let standing = store
        .findings(
            &ready.owner.principal,
            &ready.owner.workspace,
            Some(&ready.asset),
        )
        .await
        .map_err(fail)?
        .map_err(fail)?;
    let latest = standing
        .assets
        .first()
        .and_then(|asset| asset.latest_scan.as_ref())
        .ok_or("the asset has a latest scan")?;
    assert_eq!(latest.scan_id, ready.scan);
    Ok(latest.clone())
}

async fn view_of(store: &AssetStore, ready: &Ready) -> Result<ScanView, Failure> {
    let (view, _, _) = store
        .scan(&ready.owner.principal, &ready.owner.workspace, &ready.scan)
        .await
        .map_err(fail)?
        .map_err(fail)?;
    Ok(view)
}

async fn read_blob(store: &AssetStore, scan: &str, lease: &str) -> Outcome {
    store
        .reserve_blob(scan, lease, 60, BLOB, 1024, reading, CORRELATION)
        .await
        .map_err(fail)?
        .map_err(fail)?;
    let (_, _, released) = store
        .release_blob(
            scan,
            lease,
            60,
            BLOB,
            Delivered::Text(6, 1),
            reading,
            CORRELATION,
        )
        .await
        .map_err(fail)?
        .map_err(fail)?;
    if released {
        Ok(())
    } else {
        Err("the blob is released".into())
    }
}

/// The hosted failure, in the store: every attempt's lease lapses (a worker
/// that cannot renew), each is claimed again only after its backoff, and the
/// last leaves the scan failed for want of attempts. Each moment is in the
/// audit with the stage its attempt had reached, the scan says where the
/// last one stopped, nothing is published, and no old lease reads or
/// publishes anything.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_lapsed_scan_without_attempts_fails_and_publishes_nothing() -> Outcome {
    let mut scratch = Scratch::new().await?;
    let store = writer(&mut scratch, PATIENT).await?;
    let first = ready(&store, &scratch, 1600).await?;
    read_blob(&store, &first.scan, &first.lease).await?;
    let mut leases = vec![first.lease.clone()];
    // Attempts 2 and 3: each claimed after its backoff, each says where it is, then stops renewing.
    for (made, progress) in (1_u32..).zip([
        Progress {
            stage: "analysing",
            counted: None,
        },
        Progress {
            stage: "scanning",
            counted: Some(Counted { done: 1, total: 2 }),
        },
    ]) {
        lapse(&scratch, &first.scan, made * RETRY_BACKOFF_SECONDS + 1).await?;
        let lease = format!("lease-attempt-{made}-0123456789abcdef0123456789");
        let claimed = store
            .claim_scan("race-retry", &lease, 60, RULESET, CORRELATION)
            .await
            .map_err(fail)?
            .ok_or("claimed again once its backoff passed")?;
        assert_eq!(claimed.scan_id, first.scan);
        let (_, beat) = store
            .heartbeat(
                &first.scan,
                &lease,
                60,
                Some(progress),
                running,
                CORRELATION,
            )
            .await
            .map_err(fail)?
            .map_err(fail)?;
        assert_eq!(beat, Verdict::Go);
        leases.push(lease);
    }
    let held = view_of(&store, &first).await?;
    assert_eq!(
        (
            held.stage.as_str(),
            held.progress,
            held.attempts,
            held.failed_stage.as_deref()
        ),
        (
            "scanning",
            Some(Counted { done: 1, total: 2 }),
            3,
            Some("analysing")
        ),
        "the third attempt is counting, and the second stopped while analysing"
    );
    let before = delivery(&scratch, &first.scan).await?;
    lapse(&scratch, &first.scan, 1).await?;
    // Lapsed with no attempt left: it will not be claimed again, so neither
    // the assessment nor the scan names a time to try again; the scan says
    // where this last attempt stopped.
    assert_eq!(latest_retry(&store, &first).await?, None);
    let lapsed = view_of(&store, &first).await?;
    assert_eq!(
        (
            lapsed.state.as_str(),
            lapsed.retry_at,
            lapsed.failed_stage.as_deref()
        ),
        ("running", None, Some("scanning"))
    );
    assert!(
        lapsed.lapsed_at.is_some(),
        "the scan says its attempt lapsed, and when"
    );
    assert!(
        store
            .claim_scan(
                "race-retry",
                "lease-attempt-4-0123456789abcdef0123456789",
                60,
                RULESET,
                CORRELATION
            )
            .await
            .map_err(fail)?
            .is_none(),
        "no attempt is left to claim"
    );
    assert_eq!(
        scan_state(&scratch, &first.scan).await?,
        ("failed".to_owned(), "attempts_spent".to_owned(), 0)
    );
    let ended = view_of(&store, &first).await?;
    assert_eq!(
        (
            ended.stage.as_str(),
            ended.failed_stage.as_deref(),
            ended.attempts,
            ended.max_attempts,
            ended.progress,
            ended.retry_at.is_none()
        ),
        ("finished", Some("scanning"), 3, 3, None, true)
    );
    assert_eq!(
        ended.lapsed_at, None,
        "an ended scan holds no lease to lapse"
    );
    assert!(ended.started_at.is_some() && ended.listed_at.is_some() && ended.finished_at.is_some());
    assert_eq!(
        trail(&scratch, &first.scan).await?,
        said(&[
            ("attempt_started", "claimed"),
            ("lease_lapsed", "reading"),
            ("attempt_started", "claimed"),
            ("lease_lapsed", "analysing"),
            ("attempt_started", "claimed"),
            ("attempts_spent", "scanning"),
        ])
    );
    // Every lease the scan ever had: nothing read, nothing published.
    for lease in &leases {
        let publication = store
            .publish_scan(
                &first.scan,
                lease,
                RULESET,
                Vec::new(),
                coverage(),
                publishing,
                CORRELATION,
            )
            .await
            .map_err(fail)?;
        assert_eq!(
            publication,
            Err(Refused::Unknown),
            "{lease} publishes nothing"
        );
        let released = store
            .release_blob(
                &first.scan,
                lease,
                60,
                BLOB,
                Delivered::Text(6, 1),
                reading,
                CORRELATION,
            )
            .await
            .map_err(fail)?;
        assert!(released.is_err(), "{lease} releases nothing");
    }
    assert_eq!(
        delivery(&scratch, &first.scan).await?,
        before,
        "the broker's counts stand"
    );
    assert_eq!(scan_state(&scratch, &first.scan).await?.2, 0, "no finding");
    scratch.drop().await
}

/// A lapsed attempt is claimed again only once its backoff has passed:
/// [`RETRY_BACKOFF_SECONDS`] per attempt made, after its lease ended. The
/// scan says when, by the claim's own test. The claim gives what is left of
/// the time all attempts share.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_lapsed_attempt_waits_out_its_backoff() -> Outcome {
    let mut scratch = Scratch::new().await?;
    let store = writer(&mut scratch, PATIENT).await?;
    let first = ready(&store, &scratch, 1610).await?;
    let claim = |lease: &'static str| {
        let store = store.clone();
        async move {
            store
                .claim_scan("race-backoff", lease, 60, RULESET, CORRELATION)
                .await
                .map_err(fail)
        }
    };
    lapse(&scratch, &first.scan, 1).await?;
    assert!(
        claim("lease-backoff-a-0123456789abcdef0123456789")
            .await?
            .is_none(),
        "not at once"
    );
    let waiting = view_of(&store, &first).await?;
    let mut owner = scratch.owner().await?;
    let expected: String = sqlx::query_scalar(
        "SELECT to_char((lease_expires_at + attempts * make_interval(secs => $2)) AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS\"Z\"')
           FROM nv_code_scans WHERE scan_id = $1::uuid",
    )
    .bind(&first.scan)
    .bind(f64::from(RETRY_BACKOFF_SECONDS))
    .fetch_one(&mut owner)
    .await?;
    owner.close().await?;
    assert_eq!(
        latest_retry(&store, &first).await?.as_ref(),
        Some(&expected),
        "the assessment names the same time"
    );
    assert_eq!(
        (waiting.state.as_str(), waiting.retry_at),
        ("running", Some(expected)),
        "it says when it may be claimed again"
    );
    lapse(&scratch, &first.scan, RETRY_BACKOFF_SECONDS - 2).await?;
    assert!(
        claim("lease-backoff-b-0123456789abcdef0123456789")
            .await?
            .is_none(),
        "not within its backoff"
    );
    lapse(&scratch, &first.scan, RETRY_BACKOFF_SECONDS + 1).await?;
    let second = claim("lease-backoff-c-0123456789abcdef0123456789")
        .await?
        .ok_or("claimed once the backoff passed")?;
    assert!(
        (590..=600).contains(&second.remaining_seconds),
        "{}",
        second.remaining_seconds
    );
    // A second lapse waits twice as long.
    lapse(&scratch, &first.scan, RETRY_BACKOFF_SECONDS + 1).await?;
    assert!(
        claim("lease-backoff-d-0123456789abcdef0123456789")
            .await?
            .is_none(),
        "a longer backoff the second time"
    );
    // The time is the scan's: after an attempt that held its lease for 595 s, the next has what is left.
    lapse(&scratch, &first.scan, 2 * RETRY_BACKOFF_SECONDS + 1).await?;
    held_for(&scratch, &first.scan, 595).await?;
    let third = claim("lease-backoff-e-0123456789abcdef0123456789")
        .await?
        .ok_or("claimed once the longer backoff passed")?;
    assert!(third.remaining_seconds <= 5, "{}", third.remaining_seconds);
    assert_eq!(view_of(&store, &first).await?.attempts, 3);
    scratch.drop().await
}

/// While a lapsed attempt waits out its backoff, both reads say the stage
/// that attempt reached, not where an earlier attempt stopped, and the
/// claim that follows records the same stage.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_lapsed_attempt_names_its_own_stage_in_its_backoff() -> Outcome {
    let mut scratch = Scratch::new().await?;
    let store = writer(&mut scratch, PATIENT).await?;
    let first = ready(&store, &scratch, 1615).await?;
    // Attempt 1 lapses while listing; attempt 2 reaches publishing, then lapses.
    lapse(&scratch, &first.scan, RETRY_BACKOFF_SECONDS + 1).await?;
    let lease = "lease-stage-b-0123456789abcdef0123456789";
    store
        .claim_scan("race-stage", lease, 60, RULESET, CORRELATION)
        .await
        .map_err(fail)?
        .ok_or("claimed again once its backoff passed")?;
    let (_, beat) = store
        .heartbeat(
            &first.scan,
            lease,
            60,
            Some(Progress {
                stage: "publishing",
                counted: None,
            }),
            running,
            CORRELATION,
        )
        .await
        .map_err(fail)?
        .map_err(fail)?;
    assert_eq!(beat, Verdict::Go);
    let running = view_of(&store, &first).await?;
    assert_eq!(
        running.failed_stage.as_deref(),
        Some("listing"),
        "while attempt 2 runs, attempt 1 is the last that stopped"
    );
    assert_eq!(
        (running.lapsed_at, latest(&store, &first).await?.lapsed_at),
        (None, None),
        "attempt 2 holds its lease: the scan and the assessment say it has not lapsed"
    );
    lapse(&scratch, &first.scan, 1).await?;
    let waiting = view_of(&store, &first).await?;
    assert_eq!(
        (
            waiting.state.as_str(),
            waiting.stage.as_str(),
            waiting.failed_stage.as_deref(),
            waiting.retry_at.is_some()
        ),
        ("running", "publishing", Some("publishing"), true)
    );
    let record = latest(&store, &first).await?;
    assert_eq!(
        (record.failed_stage.as_deref(), record.retry_at.is_some()),
        (Some("publishing"), true)
    );
    assert!(waiting.lapsed_at.is_some() && record.lapsed_at.is_some());
    lapse(&scratch, &first.scan, 2 * RETRY_BACKOFF_SECONDS + 1).await?;
    store
        .claim_scan(
            "race-stage",
            "lease-stage-c-0123456789abcdef0123456789",
            60,
            RULESET,
            CORRELATION,
        )
        .await
        .map_err(fail)?
        .ok_or("claimed once the longer backoff passed")?;
    assert_eq!(
        view_of(&store, &first).await?.failed_stage.as_deref(),
        Some("publishing"),
        "the claim records the stage the reads named"
    );
    scratch.drop().await
}

/// How many audit rows there are, and whether the scan was asked to stop.
async fn written(scratch: &Scratch, scan: &str) -> Result<(i64, bool), Failure> {
    let mut owner = scratch.owner().await?;
    let rows: (i64, bool) = sqlx::query_as(
        "SELECT (SELECT count(*) FROM nv_asset_audit), (SELECT cancel_requested FROM nv_code_scans WHERE scan_id = $1::uuid)",
    )
    .bind(scan)
    .fetch_one(&mut owner)
    .await?;
    owner.close().await?;
    Ok(rows)
}

/// A cancellation asked for while a scan runs: recorded with the asset, the
/// scan and the stage it was at; the publication that follows is refused
/// and nothing lands. A lapsed scan that was asked to stop ends cancelled,
/// not failed, even with no attempts left. A finished scan has nothing to
/// cancel, and nothing is written.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_cancelled_running_scan_publishes_nothing() -> Outcome {
    let mut scratch = Scratch::new().await?;
    let store = writer(&mut scratch, PATIENT).await?;
    let first = ready(&store, &scratch, 1620).await?;
    read_blob(&store, &first.scan, &first.lease).await?;
    let (p, w) = (&first.owner.principal, &first.owner.workspace);
    let asked = store
        .cancel_scan(p, w, &first.scan, CORRELATION)
        .await
        .map_err(fail)?
        .map_err(fail)?;
    assert_eq!(asked, "running", "a running scan is asked to stop");
    let mut owner = scratch.owner().await?;
    let recorded: (String, String, Option<String>, Option<String>, Option<String>) = sqlx::query_as(
        "SELECT decision, reason, asset_id::text, job_id::text, scan_stage FROM nv_asset_audit WHERE stage = 'cancel' AND workspace_id = $1::uuid",
    )
    .bind(w)
    .fetch_one(&mut owner)
    .await?;
    owner.close().await?;
    assert_eq!(
        recorded,
        (
            "record".to_owned(),
            "cancel_requested".to_owned(),
            Some(first.asset.clone()),
            Some(first.scan.clone()),
            Some("reading".to_owned())
        )
    );
    let finding = Finding {
        finding_id: "f-cancelled".to_owned(),
        rule_id: "SEC-011".to_owned(),
        category: "injection".to_owned(),
        severity: "critical".to_owned(),
        verdict: "confirmed".to_owned(),
        title: "t".to_owned(),
        why: String::new(),
        fix: String::new(),
        path: Some("a.js".to_owned()),
        line: Some(1),
        evidence: None,
        advisories: Vec::new(),
        advisory_binding: None,
    };
    let read_one = serde_json::json!({
        "filesInTree": 1, "eligible": 1, "read": 1, "unreadable": 0, "skipped": {},
        "treeTruncated": false, "complete": true, "limits": []
    });
    let published = store
        .publish_scan(
            &first.scan,
            &first.lease,
            RULESET,
            vec![finding],
            read_one,
            publishing,
            CORRELATION,
        )
        .await
        .map_err(fail)?
        .map_err(fail)?;
    assert_eq!(published, Verdict::Stop(Ending::Cancelled, "cancelled"));
    assert_eq!(
        scan_state(&scratch, &first.scan).await?,
        ("cancelled".to_owned(), "cancelled".to_owned(), 0)
    );
    assert_eq!(
        view_of(&store, &first).await?.failed_stage.as_deref(),
        Some("publishing")
    );

    // Asked to stop, then its lease lapsed with no attempt left: cancelled, as asked.
    let other = ready(&store, &scratch, 1621).await?;
    let mut owner = scratch.owner().await?;
    sqlx::query("UPDATE nv_code_scans SET max_attempts = 1 WHERE scan_id = $1::uuid")
        .bind(&other.scan)
        .execute(&mut owner)
        .await?;
    owner.close().await?;
    store
        .cancel_scan(
            &other.owner.principal,
            &other.owner.workspace,
            &other.scan,
            CORRELATION,
        )
        .await
        .map_err(fail)?
        .map_err(fail)?;
    lapse(&scratch, &other.scan, 1).await?;
    assert!(
        store
            .claim_scan(
                "race-cancel",
                "lease-cancel-0123456789abcdef0123456789",
                60,
                RULESET,
                CORRELATION
            )
            .await
            .map_err(fail)?
            .is_none()
    );
    assert_eq!(
        scan_state(&scratch, &other.scan).await?,
        ("cancelled".to_owned(), "cancelled".to_owned(), 0)
    );
    assert_eq!(
        trail(&scratch, &other.scan).await?,
        said(&[("attempt_started", "claimed"), ("cancelled", "listing")])
    );

    // Asked to stop with attempts left, then lapsed: it ends cancelled at the
    // next claim, so neither read names a time to try again.
    let asked = ready(&store, &scratch, 1623).await?;
    store
        .cancel_scan(
            &asked.owner.principal,
            &asked.owner.workspace,
            &asked.scan,
            CORRELATION,
        )
        .await
        .map_err(fail)?
        .map_err(fail)?;
    lapse(&scratch, &asked.scan, 1).await?;
    let waiting = view_of(&store, &asked).await?;
    assert_eq!(
        (waiting.state.as_str(), waiting.attempts, waiting.retry_at),
        ("running", 1, None)
    );
    assert_eq!(latest_retry(&store, &asked).await?, None);
    assert!(
        store
            .claim_scan(
                "race-cancel",
                "lease-cancel-b-0123456789abcdef0123456789",
                60,
                RULESET,
                CORRELATION
            )
            .await
            .map_err(fail)?
            .is_none()
    );
    assert_eq!(
        scan_state(&scratch, &asked.scan).await?,
        ("cancelled".to_owned(), "cancelled".to_owned(), 0)
    );

    // Finished: its state, and nothing written.
    let done = ready(&store, &scratch, 1622).await?;
    assert_eq!(publish(&store, &done, publishing).await?, Verdict::Go);
    let before = written(&scratch, &done.scan).await?;
    assert_eq!(
        store
            .cancel_scan(
                &done.owner.principal,
                &done.owner.workspace,
                &done.scan,
                CORRELATION
            )
            .await
            .map_err(fail)?,
        Ok("succeeded".to_owned())
    );
    assert_eq!(
        written(&scratch, &done.scan).await?,
        before,
        "nothing written for a finished scan"
    );
    scratch.drop().await
}

/// Steps record where the scan is: the claim, the tree, a read, what the
/// worker says (a bare renewal says nothing), and the end.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn every_step_records_where_the_scan_is() -> Outcome {
    let mut scratch = Scratch::new().await?;
    let store = writer(&mut scratch, PATIENT).await?;
    let first = ready(&store, &scratch, 1640).await?;
    let listed = view_of(&store, &first).await?;
    assert_eq!(
        (
            listed.stage.as_str(),
            listed.attempts,
            listed.max_attempts,
            listed.progress
        ),
        ("listing", 1, 3, None)
    );
    assert!(
        listed.started_at.is_some()
            && listed.listed_at.is_some()
            && listed.last_progress_at.is_some()
    );
    read_blob(&store, &first.scan, &first.lease).await?;
    assert_eq!(view_of(&store, &first).await?.stage, "reading");
    let beat = |progress: Option<Progress>| {
        let (store, scan, lease) = (store.clone(), first.scan.clone(), first.lease.clone());
        async move {
            store
                .heartbeat(&scan, &lease, 60, progress, running, CORRELATION)
                .await
                .map_err(fail)?
                .map_err(fail)
                .map(|(_, verdict)| verdict)
        }
    };
    let counted = Progress {
        stage: "reading",
        counted: Some(Counted { done: 1, total: 4 }),
    };
    assert_eq!(beat(Some(counted)).await?, Verdict::Go);
    let reading = view_of(&store, &first).await?;
    assert_eq!(
        (reading.stage.as_str(), reading.progress),
        ("reading", Some(Counted { done: 1, total: 4 }))
    );
    assert_eq!(beat(None).await?, Verdict::Go);
    assert_eq!(
        view_of(&store, &first).await?.progress,
        reading.progress,
        "a bare renewal moves nothing"
    );
    let analysing = Progress {
        stage: "analysing",
        counted: None,
    };
    assert_eq!(beat(Some(analysing)).await?, Verdict::Go);
    let moved = view_of(&store, &first).await?;
    assert_eq!(
        (moved.stage.as_str(), moved.progress),
        ("analysing", None),
        "a new stage starts uncounted"
    );
    assert_eq!(publish(&store, &first, publishing).await?, Verdict::Go);
    let done = view_of(&store, &first).await?;
    assert_eq!(
        (
            done.state.as_str(),
            done.stage.as_str(),
            done.progress,
            done.failed_stage
        ),
        ("succeeded", "finished", None, None)
    );
    let mut owner = scratch.owner().await?;
    let published: Option<String> = sqlx::query_scalar(
        "SELECT scan_stage FROM nv_asset_audit WHERE job_id = $1::uuid AND reason = 'published'",
    )
    .bind(&first.scan)
    .fetch_one(&mut owner)
    .await?;
    owner.close().await?;
    assert_eq!(published.as_deref(), Some("publishing"));
    scratch.drop().await
}

/// One workspace, six repositories: one with findings, one read in full
/// with none, one read in part, one whose scan failed, one scanned and then
/// deselected, one never selected. The assessment lists the five in scope,
/// each with how its latest scan ended and its latest that succeeded; the
/// activity reads back every event once, a page at a time, and only what a
/// filter asks for.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_assessment_and_the_activity_read_back_every_asset_and_event() -> Outcome {
    use nv_authority_pg::activity::{Cursor, Page};
    let mut scratch = Scratch::new().await?;
    let store = writer(&mut scratch, PATIENT).await?;
    let installation = 1630;
    let (alice, connection) = bound(
        &store,
        &scratch,
        installation,
        &[101, 102, 103, 104, 105, 106],
    )
    .await?;
    let complete = serde_json::json!({
        "filesInTree": 1, "eligible": 1, "read": 1, "unreadable": 0, "skipped": {},
        "treeTruncated": false, "complete": true, "limits": ["dependency_advisories_not_checked"]
    });
    let finding = Finding {
        finding_id: "f-assessed".to_owned(),
        rule_id: "SEC-011".to_owned(),
        category: "injection".to_owned(),
        severity: "serious".to_owned(),
        verdict: "needs-validation".to_owned(),
        title: "t".to_owned(),
        why: String::new(),
        fix: String::new(),
        path: Some("a.js".to_owned()),
        line: Some(1),
        evidence: None,
        advisories: Vec::new(),
        advisory_binding: None,
    };
    let mut scans = Vec::new();
    for repository in 101..=105_u64 {
        let scan = scan_of(
            &store,
            alice.clone(),
            connection.clone(),
            installation,
            repository,
        )
        .await?;
        let (findings, cover) = match repository {
            101 => (vec![finding.clone()], Some(complete.clone())),
            102 | 105 => (Vec::new(), Some(complete.clone())),
            103 => (Vec::new(), Some(coverage())),
            _ => (Vec::new(), None),
        };
        if let Some(cover) = cover {
            if cover.get("read") == Some(&serde_json::json!(1)) {
                read_blob(&store, &scan.scan, &scan.lease).await?;
            }
            let published = store
                .publish_scan(
                    &scan.scan,
                    &scan.lease,
                    RULESET,
                    findings,
                    cover,
                    publishing,
                    CORRELATION,
                )
                .await
                .map_err(fail)?
                .map_err(fail)?;
            assert_eq!(published, Verdict::Go, "repo-{repository} published");
        } else {
            store
                .end_scan(
                    &scan.scan,
                    &scan.lease,
                    Ending::Failed,
                    "engine_error",
                    CORRELATION,
                )
                .await
                .map_err(fail)?
                .map_err(fail)?;
        }
        scans.push(scan);
    }
    let deselected = scans.get(4).ok_or("repo-105")?;
    store
        .deselect(
            &alice.principal,
            &alice.workspace,
            &deselected.asset,
            CORRELATION,
        )
        .await
        .map_err(fail)?
        .map_err(fail)?;

    let standing = store
        .findings(&alice.principal, &alice.workspace, None)
        .await
        .map_err(fail)?
        .map_err(fail)?;
    assert_eq!(
        (standing.assets_scanned, standing.assets_truncated),
        (4, false)
    );
    let read: Vec<_> = standing
        .assets
        .iter()
        .map(|one| {
            (
                one.full_name.clone(),
                one.selected,
                one.presence.clone(),
                one.latest_scan.as_ref().map(|scan| scan.state.clone()),
                one.latest_scan
                    .as_ref()
                    .and_then(|scan| scan.failed_stage.clone()),
                one.latest_succeeded
                    .as_ref()
                    .map(|scan| (scan.coverage.complete, scan.scan.finding_count)),
            )
        })
        .collect();
    let name = |id: u64| format!("octo-{installation}/repo-{id}");
    let listed = "listed".to_owned();
    assert_eq!(
        read,
        vec![
            (
                name(101),
                true,
                listed.clone(),
                Some("succeeded".to_owned()),
                None,
                Some((true, Some(1)))
            ),
            (
                name(102),
                true,
                listed.clone(),
                Some("succeeded".to_owned()),
                None,
                Some((true, Some(0)))
            ),
            (
                name(103),
                true,
                listed.clone(),
                Some("succeeded".to_owned()),
                None,
                Some((false, Some(0)))
            ),
            (
                name(104),
                true,
                listed.clone(),
                Some("failed".to_owned()),
                Some("listing".to_owned()),
                None
            ),
            (
                name(105),
                false,
                listed,
                Some("succeeded".to_owned()),
                None,
                Some((true, Some(0)))
            ),
        ],
        "five in scope, the never-selected sixth left out"
    );
    let first = standing.assets.first().ok_or("repo-101")?;
    let succeeded = first
        .latest_succeeded
        .as_ref()
        .ok_or("its succeeded scan")?;
    assert_eq!(
        (
            succeeded.scan.ruleset_digest.as_deref(),
            succeeded.scan.attempts,
            succeeded.scan.max_attempts,
            succeeded.coverage.eligible,
            succeeded.coverage.read,
            succeeded.coverage.unsupported,
            succeeded.coverage.oversize,
            succeeded.coverage.limits.clone(),
        ),
        (
            Some(RULESET),
            1,
            3,
            1,
            1,
            None,
            0,
            vec!["dependency_advisories_not_checked".to_owned()]
        )
    );
    assert!(succeeded.scan.started_at.is_some() && succeeded.scan.finished_at.is_some());
    let failed = scans.get(3).ok_or("repo-104")?;
    let one = store
        .findings(&alice.principal, &alice.workspace, Some(&failed.asset))
        .await
        .map_err(fail)?
        .map_err(fail)?;
    assert_eq!(one.assets.len(), 1, "one asset when one is asked for");
    assert_eq!(
        one.assets
            .first()
            .and_then(|asset| asset.latest_scan.as_ref())
            .map(|scan| scan.reason.as_str()),
        Some("engine_error")
    );

    // Every event, a page of four at a time.
    let page = |query: Page| {
        let (store, p, w) = (
            store.clone(),
            alice.principal.clone(),
            alice.workspace.clone(),
        );
        async move {
            store
                .activity_page(&p, &w, query)
                .await
                .map_err(fail)?
                .map_err(fail)
        }
    };
    let everything = page(Page::default()).await?;
    assert!(!everything.truncated && everything.next_cursor.is_none());
    let ids: Vec<String> = everything
        .events
        .iter()
        .map(|event| event.event_id.clone())
        .collect();
    assert!(ids.len() > 8, "enough to page through ({})", ids.len());
    let mut paged = Vec::new();
    let mut before = None;
    loop {
        let read = page(Page {
            before: before.take(),
            limit: Some(4),
            ..Page::default()
        })
        .await?;
        assert!(read.events.len() <= 4);
        assert_eq!(read.truncated, read.next_cursor.is_some());
        paged.extend(read.events.iter().map(|event| event.event_id.clone()));
        match read.next_cursor {
            Some(cursor) => {
                before = Some(Cursor::parse(&cursor).ok_or("a cursor the store reads back")?);
            }
            None => break,
        }
    }
    assert_eq!(paged, ids, "the pages, in order, hold every event once");
    let of_failed = page(Page {
        scan_id: Some(failed.scan.clone()),
        ..Page::default()
    })
    .await?;
    let reasons: Vec<&str> = of_failed
        .events
        .iter()
        .map(|event| event.reason.as_str())
        .collect();
    assert!(
        of_failed
            .events
            .iter()
            .all(|event| event.scan_id.as_deref() == Some(failed.scan.as_str()))
    );
    for reason in ["admitted", "attempt_started", "tree_listed", "engine_error"] {
        assert!(reasons.contains(&reason), "{reason} in {reasons:?}");
    }
    let ending = of_failed
        .events
        .iter()
        .find(|event| event.reason == "engine_error")
        .ok_or("the ending")?;
    assert_eq!(ending.scan_stage.as_deref(), Some("listing"));
    let narrowed = page(Page {
        stage: Some("scan".to_owned()),
        decision: Some("allow".to_owned()),
        asset_id: Some(first.asset_id.clone()),
        ..Page::default()
    })
    .await?;
    assert_eq!(
        narrowed
            .events
            .iter()
            .map(|event| (
                event.stage.as_str(),
                event.decision.as_str(),
                event.reason.as_str()
            ))
            .collect::<Vec<_>>(),
        [("scan", "allow", "published")]
    );
    scratch.drop().await
}

/// A blob id of the batch tests: its digit, forty times.
fn blob(digit: u8) -> String {
    format!("{digit:x}").repeat(40)
}

/// A tree of blobs, each `f<digit>.js` with its id and listed size.
fn tree(sizes: &[(u8, u64)]) -> Vec<TreeFile> {
    sizes
        .iter()
        .map(|(digit, size)| TreeFile {
            path: format!("f{digit}.js"),
            kind: "blob".to_owned(),
            sha: Some(blob(*digit)),
            size: Some(*size),
        })
        .collect()
}

type FileRecord = (String, bool, bool, Option<String>, Option<i32>, Option<i32>);

/// What the broker recorded of a scan: its four counts, and each file's path,
/// served, withheld, delivery, released attempt and lines, by path.
async fn record(
    scratch: &Scratch,
    scan: &str,
) -> Result<((i64, i64, i64, i64), Vec<FileRecord>), Failure> {
    let mut owner = scratch.owner().await?;
    let counts: (i64, i64, i64, i64) = sqlx::query_as(
        "SELECT files_served::int8, bytes_served, files_released::int8, bytes_released FROM nv_code_scans WHERE scan_id = $1::uuid",
    )
    .bind(scan)
    .fetch_one(&mut owner)
    .await?;
    let files: Vec<FileRecord> = sqlx::query_as(
        "SELECT path, served, withheld, delivery, released_attempt, lines FROM nv_code_scan_files WHERE scan_id = $1::uuid ORDER BY path",
    )
    .bind(scan)
    .fetch_all(&mut owner)
    .await?;
    owner.close().await?;
    Ok((counts, files))
}

/// How many times the scan's audit records this decision and reason.
async fn recorded(
    scratch: &Scratch,
    scan: &str,
    decision: &str,
    reason: &str,
) -> Result<i64, Failure> {
    let mut owner = scratch.owner().await?;
    let count: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM nv_asset_audit WHERE job_id = $1::uuid AND decision = $2 AND reason = $3",
    )
    .bind(scan)
    .bind(decision)
    .bind(reason)
    .fetch_one(&mut owner)
    .await?;
    owner.close().await?;
    Ok(count)
}

const ROOMY: Budget = Budget {
    files: 10,
    bytes: 10_000,
    seconds: 600,
    attempts: 3,
};
const BATCH_BYTES: u64 = 1 << 20;

/// A batch is answered and charged as the same reads one at a time are:
/// the same grants, the same releases, the same counts and the same record
/// of every file (one of two paths of a blob, one too large to ask for, one
/// not text, one GitHub did not give, one of another size than listed, one
/// GitHub found too large). Released again, it counts the file once, as a
/// read again does.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_batch_is_answered_and_charged_as_single_reads_are() -> Outcome {
    let mut scratch = Scratch::new().await?;
    let store = writer(&mut scratch, PATIENT).await?;
    let (alice, connection) = bound(&store, &scratch, 960, &[101, 102]).await?;
    let mut files = tree(&[(1, 6), (2, 7), (3, 8), (4, 9), (5, 2000), (6, 10)]);
    files.push(TreeFile {
        path: "same-as-f1.js".to_owned(),
        kind: "blob".to_owned(),
        sha: Some(blob(1)),
        size: Some(6),
    });
    let one = scan_with(
        &store,
        alice.clone(),
        connection.clone(),
        (960, 101),
        ROOMY,
        files.clone(),
    )
    .await?;
    let many = scan_with(&store, alice, connection, (960, 102), ROOMY, files).await?;
    let shas: Vec<String> = (1..=6).map(blob).collect();
    let answers = [
        Delivered::Text(6, 2),
        Delivered::NotText,
        Delivered::Unavailable,
        Delivered::Text(5, 1),
        Delivered::Text(0, 1),
        Delivered::TooLarge,
    ];
    // One at a time.
    let mut single = (Vec::new(), Vec::new());
    for (sha, answer) in shas.iter().zip(answers) {
        let (_, verdict, reserve) = store
            .reserve_blob(&one.scan, &one.lease, 60, sha, 1024, reading, CORRELATION)
            .await
            .map_err(fail)?
            .map_err(fail)?;
        assert_eq!(verdict, Verdict::Go);
        let reserve = reserve.ok_or("a reservation")?;
        single.0.push(reserve);
        if reserve == Reserve::Granted {
            let (_, verdict, released) = store
                .release_blob(&one.scan, &one.lease, 60, sha, answer, reading, CORRELATION)
                .await
                .map_err(fail)?
                .map_err(fail)?;
            assert_eq!(verdict, Verdict::Go);
            single.1.push(released);
        }
    }
    // In one batch.
    let (_, verdict, batch) = store
        .reserve_blobs(
            &many.scan,
            &many.lease,
            60,
            &shas,
            1024,
            BATCH_BYTES,
            reading,
            CORRELATION,
        )
        .await
        .map_err(fail)?
        .map_err(fail)?;
    assert_eq!(verdict, Verdict::Go);
    let Some(Batch::Reserved(reserved)) = batch else {
        return Err(format!("the batch is reserved: {batch:?}").into());
    };
    assert_eq!(reserved, single.0, "the same grants");
    let delivered: Vec<(String, Delivered)> = shas
        .iter()
        .zip(answers)
        .zip(&reserved)
        .filter(|(_, reserve)| **reserve == Reserve::Granted)
        .map(|((sha, answer), _)| (sha.clone(), answer))
        .collect();
    let (_, verdict, released) = store
        .release_blobs(
            &many.scan,
            &many.lease,
            60,
            &delivered,
            reading,
            CORRELATION,
        )
        .await
        .map_err(fail)?
        .map_err(fail)?;
    assert_eq!(verdict, Verdict::Go);
    assert_eq!(released, single.1, "the same releases");
    assert_eq!(released, vec![true, false, false, false, false]);
    let (counts, rows) = record(&scratch, &one.scan).await?;
    assert_eq!(
        counts,
        (5, 40, 1, 6),
        "five reserved, one too large; one released"
    );
    assert_eq!(
        record(&scratch, &many.scan).await?,
        (counts, rows),
        "the same counts and records"
    );
    // The same blob released again: the file counted once, its bytes again.
    let again = |scan: String, lease: String, batch: bool| {
        let store = store.clone();
        async move {
            let sha = blob(1);
            let answer = Delivered::Text(6, 2);
            let released = if batch {
                store
                    .release_blobs(&scan, &lease, 60, &[(sha, answer)], reading, CORRELATION)
                    .await
                    .map_err(fail)?
                    .map_err(fail)?
                    .2
            } else {
                vec![
                    store
                        .release_blob(&scan, &lease, 60, &sha, answer, reading, CORRELATION)
                        .await
                        .map_err(fail)?
                        .map_err(fail)?
                        .2,
                ]
            };
            Ok::<_, Failure>(released)
        }
    };
    assert_eq!(
        again(one.scan.clone(), one.lease.clone(), false).await?,
        vec![true]
    );
    assert_eq!(
        again(many.scan.clone(), many.lease.clone(), true).await?,
        vec![true]
    );
    let (counts, rows) = record(&scratch, &one.scan).await?;
    assert_eq!(
        counts,
        (5, 40, 1, 12),
        "released again: one file, its bytes twice"
    );
    assert_eq!(record(&scratch, &many.scan).await?, (counts, rows));
    scratch.drop().await
}

/// A batch is judged whole. Granted blobs past the batch's own bound reserve
/// nothing and the scan goes on; a batch that would take the scan past its
/// budget, or names a blob the tree does not list, ends the scan as the
/// single read would, and nothing of it is charged or reserved.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_batch_past_a_bound_or_outside_the_tree_reserves_nothing() -> Outcome {
    let mut scratch = Scratch::new().await?;
    let store = writer(&mut scratch, PATIENT).await?;
    let (alice, connection) = bound(&store, &scratch, 961, &[101, 102]).await?;
    let budget = Budget {
        files: 10,
        bytes: 100,
        seconds: 600,
        attempts: 3,
    };
    let files = tree(&[(1, 40), (2, 40), (3, 40)]);
    let spent = scan_with(
        &store,
        alice.clone(),
        connection.clone(),
        (961, 101),
        budget,
        files.clone(),
    )
    .await?;
    let astray = scan_with(&store, alice, connection, (961, 102), budget, files).await?;
    let ask = |scan: &Ready, shas: Vec<String>, carried: u64| {
        let (store, scan, lease) = (store.clone(), scan.scan.clone(), scan.lease.clone());
        async move {
            let (_, verdict, batch) = store
                .reserve_blobs(
                    &scan,
                    &lease,
                    60,
                    &shas,
                    1024,
                    carried,
                    reading,
                    CORRELATION,
                )
                .await
                .map_err(fail)?
                .map_err(fail)?;
            Ok::<_, Failure>((verdict, batch))
        }
    };
    assert_eq!(
        ask(&spent, vec![blob(1)], BATCH_BYTES).await?,
        (Verdict::Go, Some(Batch::Reserved(vec![Reserve::Granted])))
    );
    assert_eq!(
        ask(&spent, vec![blob(2)], 30).await?,
        (Verdict::Go, Some(Batch::TooMuch)),
        "40 bytes where a batch carries 30, within the budget"
    );
    assert_eq!(scan_state(&scratch, &spent.scan).await?.0, "running");
    let before = record(&scratch, &spent.scan).await?;
    assert_eq!(before.0, (1, 40, 0, 0), "only the first blob is charged");
    assert_eq!(
        ask(&spent, vec![blob(2), blob(3)], BATCH_BYTES).await?,
        (Verdict::Stop(Ending::Failed, "budget_exceeded"), None),
        "120 bytes where the budget holds 100"
    );
    assert_eq!(
        scan_state(&scratch, &spent.scan).await?.1,
        "budget_exceeded"
    );
    assert_eq!(
        record(&scratch, &spent.scan).await?,
        before,
        "nothing of the batch charged or reserved"
    );
    assert_eq!(
        recorded(&scratch, &spent.scan, "deny", "budget_exceeded").await?,
        1
    );

    let foreign = "9".repeat(40);
    assert_eq!(
        ask(&astray, vec![blob(1), foreign], BATCH_BYTES).await?,
        (Verdict::Stop(Ending::Failed, "outside_tree"), None)
    );
    assert_eq!(scan_state(&scratch, &astray.scan).await?.1, "outside_tree");
    let (counts, rows) = record(&scratch, &astray.scan).await?;
    assert_eq!(counts, (0, 0, 0, 0));
    assert!(
        rows.iter().all(|row| !row.1 && !row.2),
        "no blob of the batch reserved: {rows:?}"
    );
    assert_eq!(
        recorded(&scratch, &astray.scan, "deny", "outside_tree").await?,
        1
    );
    scratch.drop().await
}

/// A batch on a lease that lapsed reads and releases nothing; a cancelled
/// scan ends cancelled at its next batch; a release after the repository was
/// deselected ends the scan fenced and releases nothing, the reservation
/// charged.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_batch_on_a_lapsed_or_stopped_scan_releases_nothing() -> Outcome {
    let mut scratch = Scratch::new().await?;
    let store = writer(&mut scratch, PATIENT).await?;
    let (alice, connection) = bound(&store, &scratch, 962, &[101, 102, 103]).await?;
    let files = tree(&[(1, 6), (2, 7)]);
    let mut scans = Vec::new();
    for repository in [101, 102, 103] {
        scans.push(
            scan_with(
                &store,
                alice.clone(),
                connection.clone(),
                (962, repository),
                ROOMY,
                files.clone(),
            )
            .await?,
        );
    }
    let [lapsed, cancelled, fenced] = scans.as_slice() else {
        return Err("three scans".into());
    };
    let shas = vec![blob(1), blob(2)];
    let answers: Vec<(String, Delivered)> = shas
        .iter()
        .map(|sha| (sha.clone(), Delivered::Text(6, 1)))
        .collect();

    lapse(&scratch, &lapsed.scan, 1).await?;
    let reserved = store
        .reserve_blobs(
            &lapsed.scan,
            &lapsed.lease,
            60,
            &shas,
            1024,
            BATCH_BYTES,
            reading,
            CORRELATION,
        )
        .await
        .map_err(fail)?;
    assert!(
        reserved.is_err(),
        "a lapsed lease reserves nothing: {reserved:?}"
    );
    let released = store
        .release_blobs(
            &lapsed.scan,
            &lapsed.lease,
            60,
            &answers,
            reading,
            CORRELATION,
        )
        .await
        .map_err(fail)?;
    assert!(
        released.is_err(),
        "a lapsed lease releases nothing: {released:?}"
    );
    assert_eq!(record(&scratch, &lapsed.scan).await?.0, (0, 0, 0, 0));

    let (p, w) = (&cancelled.owner.principal, &cancelled.owner.workspace);
    store
        .cancel_scan(p, w, &cancelled.scan, CORRELATION)
        .await
        .map_err(fail)?
        .map_err(fail)?;
    let (_, verdict, batch) = store
        .reserve_blobs(
            &cancelled.scan,
            &cancelled.lease,
            60,
            &shas,
            1024,
            BATCH_BYTES,
            reading,
            CORRELATION,
        )
        .await
        .map_err(fail)?
        .map_err(fail)?;
    assert!(
        matches!(verdict, Verdict::Stop(Ending::Cancelled, _)),
        "{verdict:?}"
    );
    assert_eq!(batch, None);
    assert_eq!(scan_state(&scratch, &cancelled.scan).await?.0, "cancelled");
    assert_eq!(record(&scratch, &cancelled.scan).await?.0, (0, 0, 0, 0));

    let (_, verdict, _) = store
        .reserve_blobs(
            &fenced.scan,
            &fenced.lease,
            60,
            &shas,
            1024,
            BATCH_BYTES,
            reading,
            CORRELATION,
        )
        .await
        .map_err(fail)?
        .map_err(fail)?;
    assert_eq!(verdict, Verdict::Go);
    // While GitHub is asked: no transaction is open, so the change lands.
    store
        .deselect(p, w, &fenced.asset, CORRELATION)
        .await
        .map_err(fail)?
        .map_err(fail)?;
    let (_, verdict, released) = store
        .release_blobs(
            &fenced.scan,
            &fenced.lease,
            60,
            &answers,
            reading,
            CORRELATION,
        )
        .await
        .map_err(fail)?
        .map_err(fail)?;
    assert!(
        matches!(verdict, Verdict::Stop(Ending::Fenced, _)),
        "{verdict:?}"
    );
    assert_eq!(released, Vec::<bool>::new());
    assert_eq!(scan_state(&scratch, &fenced.scan).await?.0, "fenced");
    let (counts, rows) = record(&scratch, &fenced.scan).await?;
    assert_eq!(counts, (2, 13, 0, 0), "charged, never released");
    assert!(
        rows.iter().all(|row| row.1 && row.3.is_none()),
        "reserved, never answered: {rows:?}"
    );
    scratch.drop().await
}

type Kept = (Vec<(i32, String, String)>, Option<(i32, i32, i32)>);

/// A scan's components, in order, and its inventory's attempt, listed and kept.
async fn inventory_of(scratch: &Scratch, scan: &str) -> Result<Kept, Failure> {
    let mut owner = scratch.owner().await?;
    let rows: Vec<(i32, String, String)> = sqlx::query_as(
        "SELECT ordinal, name, path FROM nv_code_scan_components WHERE scan_id = $1::uuid ORDER BY ordinal",
    )
    .bind(scan)
    .fetch_all(&mut owner)
    .await?;
    let header: Option<(i32, i32, i32)> = sqlx::query_as(
        "SELECT attempt, listed, kept FROM nv_code_scan_inventories WHERE scan_id = $1::uuid",
    )
    .bind(scan)
    .fetch_optional(&mut owner)
    .await?;
    owner.close().await?;
    Ok((rows, header))
}

fn component(name: &str, path: &str) -> Component {
    Component {
        ecosystem: "npm".to_owned(),
        name: name.to_owned(),
        version: "4.17.1".to_owned(),
        purl: Some(format!("pkg:npm/{name}@4.17.1")),
        source: "range".to_owned(),
        direct: true,
        dev: false,
        path: path.to_owned(),
    }
}

/// A component inventory (044, ADR-114 §1) is kept only under the lease,
/// only when every path it names is a file of the tree released to the
/// publishing attempt, only once per attempt, and in the engine's order;
/// a refusal keeps nothing and leaves the scan running, and a stopping
/// judge ends the scan as any step's would.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_component_inventory_names_only_released_files() -> Outcome {
    let mut scratch = Scratch::new().await?;
    let store = writer(&mut scratch, PATIENT).await?;
    let first = ready(&store, &scratch, 2400).await?;
    let send = |lease: &str, listed: u32, components: Vec<Component>| {
        let (store, scan, lease) = (store.clone(), first.scan.clone(), lease.to_owned());
        async move {
            store
                .publish_components(
                    &scan,
                    &lease,
                    60,
                    listed,
                    components,
                    publishing,
                    CORRELATION,
                )
                .await
                .map_err(fail)
        }
    };
    // Listed in the tree but not yet released: the worker never had it.
    let early = send(&first.lease, 1, vec![component("express", "a.js")]).await?;
    if early != Ok(Inventoried::Refused("components_unreleased")) {
        return Err(format!("an unreleased file is refused: {early:?}").into());
    }
    read_blob(&store, &first.scan, &first.lease).await?;
    let outside = send(&first.lease, 1, vec![component("express", "package.json")]).await?;
    if outside != Ok(Inventoried::Refused("components_unreleased")) {
        return Err(format!("a path outside the tree is refused: {outside:?}").into());
    }
    let short = send(
        &first.lease,
        1,
        vec![component("a", "a.js"), component("b", "a.js")],
    )
    .await?;
    if short != Ok(Inventoried::Refused("components_invalid")) {
        return Err(format!("more kept than listed is refused: {short:?}").into());
    }
    if inventory_of(&scratch, &first.scan).await? != (Vec::new(), None) {
        return Err("a refusal keeps nothing".into());
    }
    let stranger = send(
        "lease-stranger-0123456789abcdef0123456789",
        3,
        vec![component("a", "a.js")],
    )
    .await?;
    if stranger.is_ok() {
        return Err("another lease publishes nothing".into());
    }
    let inventory = vec![component("zod", "a.js"), component("express", "a.js")];
    if send(&first.lease, 3, inventory.clone()).await? != Ok(Inventoried::Kept) {
        return Err("the inventory is kept".into());
    }
    let expected = (
        vec![
            (0, "zod".to_owned(), "a.js".to_owned()),
            (1, "express".to_owned(), "a.js".to_owned()),
        ],
        Some((1, 3, 2)),
    );
    if inventory_of(&scratch, &first.scan).await? != expected {
        return Err("kept in the engine's order, with what it listed".into());
    }
    if send(&first.lease, 3, inventory).await? != Ok(Inventoried::Refused("components_published")) {
        return Err("an attempt publishes one inventory".into());
    }
    let mut owner = scratch.owner().await?;
    let denied: Vec<String> = sqlx::query_scalar(
        "SELECT reason FROM nv_asset_audit WHERE job_id = $1::uuid AND decision = 'deny' ORDER BY at, audit_id",
    )
    .bind(&first.scan)
    .fetch_all(&mut owner)
    .await?;
    owner.close().await?;
    if denied
        != [
            "components_unreleased",
            "components_unreleased",
            "components_invalid",
            "components_published",
        ]
    {
        return Err(format!("each refusal is in the audit: {denied:?}").into());
    }
    let cancelled = |_: &Step| Verdict::Stop(Ending::Cancelled, "cancelled");
    let stopped = store
        .publish_components(
            &first.scan,
            &first.lease,
            60,
            0,
            Vec::new(),
            cancelled,
            CORRELATION,
        )
        .await
        .map_err(fail)?;
    if stopped != Ok(Inventoried::Stopped("cancelled")) {
        return Err(format!("a stopping judge ends the scan: {stopped:?}").into());
    }
    let (state, _, _) = scan_state(&scratch, &first.scan).await?;
    if state != "cancelled" {
        return Err(format!("the scan ended cancelled, not {state}").into());
    }
    Ok(())
}

/// A question that names no package a manifest must state ([`naming`] does).
fn question(kind: &'static str, quota: u32) -> nv_authority_pg::lookups::Question {
    nv_authority_pg::lookups::Question {
        kind,
        source: "osv",
        request_key: "a".repeat(64),
        subjects: vec!["npm/lodash@4.17.20".to_owned()],
        identities: Vec::new(),
        quota,
        named_only: false,
    }
}

/// A dependency lookup (044, ADR-114 §2-§4) is charged only under the lease,
/// only while the asset's latest consent names the source, never past the
/// scan's quota for its kind, and a stopping judge ends the scan; a
/// withdrawn consent asks nothing again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_lookup_is_charged_only_with_consent_under_the_lease_within_the_quota() -> Outcome {
    use nv_authority_pg::lookups::Asked;
    let mut scratch = Scratch::new().await?;
    let store = writer(&mut scratch, PATIENT).await?;
    let first = ready(&store, &scratch, 2500).await?;
    let ask = |lease: &str, quota: u32| {
        let (store, scan, lease) = (store.clone(), first.scan.clone(), lease.to_owned());
        async move {
            store
                .ask_lookup(
                    &scan,
                    &lease,
                    60,
                    question("osv_query", quota),
                    reading,
                    CORRELATION,
                )
                .await
                .map_err(fail)
        }
    };
    if ask(&first.lease, 2).await? != Ok(Asked::NotAsked) {
        return Err("no consent, nothing charged".into());
    }
    let consent = |sources: &'static str| {
        let (scratch, scan) = (&scratch, first.scan.clone());
        async move {
            let mut owner = scratch.owner().await?;
            sqlx::query(
                "INSERT INTO nv_asset_dependency_consents(consent_id, workspace_id, asset_id, sources, registry, decided_by, decided_at)
                 SELECT gen_random_uuid(), workspace_id, asset_id, $2::text[], false, requested_by, clock_timestamp()
                   FROM nv_code_scans WHERE scan_id = $1::uuid",
            )
            .bind(&scan)
            .bind(sources)
            .execute(&mut owner)
            .await?;
            owner.close().await?;
            Ok::<(), Failure>(())
        }
    };
    consent("{osv}").await?;
    if ask("lease-stranger-0123456789abcdef0123456789", 2)
        .await?
        .is_ok()
    {
        return Err("another lease is charged nothing".into());
    }
    let mut lookups = Vec::new();
    for _ in 0..2 {
        let Ok(Asked::Charged(lookup, None)) = ask(&first.lease, 2).await? else {
            return Err("charged within the quota, nothing cached".into());
        };
        lookups.push(lookup);
    }
    if ask(&first.lease, 2).await? != Ok(Asked::QuotaExhausted) {
        return Err("past the quota nothing is asked".into());
    }
    // How each ended: a source that never answered (a timeout, a refused
    // connection, a body out of bounds) has no time it answered at.
    let ended = |status: &'static str, http_status: Option<u16>| nv_authority_pg::lookups::Answer {
        status,
        from_cache: false,
        http_status,
        body: None,
        body_sha256: None,
        fetched_at: None,
        ttl_seconds: 60,
        incomplete: Vec::new(),
        answered: Vec::new(),
    };
    for (lookup, answer) in lookups
        .iter()
        .zip([ended("unavailable", None), ended("rate_limited", Some(429))])
    {
        store
            .record_lookup(lookup, answer, CORRELATION)
            .await
            .map_err(fail)?
            .map_err(|r| format!("{r:?}"))?;
    }
    consent("{}").await?;
    if ask(&first.lease, 9).await? != Ok(Asked::NotAsked) {
        return Err("a withdrawn consent asks nothing".into());
    }
    let mut owner = scratch.owner().await?;
    let charged: i64 =
        sqlx::query_scalar("SELECT count(*) FROM nv_code_scan_lookups WHERE scan_id = $1::uuid")
            .bind(&first.scan)
            .fetch_one(&mut owner)
            .await?;
    owner.close().await?;
    if charged != 2 {
        return Err(format!("two charges, never refunded: {charged}").into());
    }
    let mut owner = scratch.owner().await?;
    let answered: Vec<(String, bool)> = sqlx::query_as(
        "SELECT status, fetched_at IS NOT NULL FROM nv_code_scan_lookups WHERE scan_id = $1::uuid ORDER BY status",
    )
    .bind(&first.scan)
    .fetch_all(&mut owner)
    .await?;
    owner.close().await?;
    if answered
        != [
            ("rate_limited".to_owned(), true),
            ("unavailable".to_owned(), false),
        ]
    {
        return Err(format!("a fetched time only for an HTTP answer: {answered:?}").into());
    }
    let cancelled = |_: &Step| Verdict::Stop(Ending::Cancelled, "cancelled");
    let stopped = store
        .ask_lookup(
            &first.scan,
            &first.lease,
            60,
            question("osv_query", 9),
            cancelled,
            CORRELATION,
        )
        .await
        .map_err(fail)?;
    if stopped != Ok(Asked::Stopped("cancelled")) {
        return Err(format!("a stopping judge ends the scan: {stopped:?}").into());
    }
    scratch.drop().await
}

/// An asset's dependencies as its owner reads them (ADR-114 §2, §4, §6):
/// nothing before a scan succeeded; then the latest succeeded scan's
/// inventory, each component with the status its latest lookup of each kind
/// ended in (an incomplete answer says so, a spent quota is told apart from
/// a question never asked and from a kind the plane never asks about the
/// ecosystem; a `PyPI` name is matched in its canonical form, whatever case
/// the inventory keeps), the advisories the scan's own OSV answer named for
/// it, and every lookup's provenance and freshness. Keeping an answer evicts
/// the source's stale answers and leaves its fresh ones; a later answer in
/// the cache changes nothing the succeeded scan read but its freshness. The
/// inventory is the succeeded attempt's: none when that attempt kept none,
/// whatever a lapsed one published. A consent is the owner's alone, given
/// or withdrawn, audited.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_owner_reads_dependencies_and_alone_consents() -> Outcome {
    use nv_authority_pg::dependencies::{Dependencies, Quotas};
    use nv_authority_pg::lookups::{Answer, EVICTED, Recorded};
    let mut scratch = Scratch::new().await?;
    let store = writer(&mut scratch, PATIENT).await?;
    let first = ready(&store, &scratch, 2600).await?;
    let (alice, asset) = (&first.owner, first.asset.as_str());
    let quotas = Quotas {
        osv_query: 2,
        licence: 600,
        registry: 1,
    };
    let read = || {
        let store = store.clone();
        async move {
            store
                .dependencies(&alice.principal, &alice.workspace, asset, quotas)
                .await
                .map_err(fail)
        }
    };
    let before = read().await?.map_err(|r| format!("{r:?}"))?;
    if before.consent.is_some() || before.scan.is_some() || !before.components.is_empty() {
        return Err(format!("nothing before a scan succeeded: {before:?}").into());
    }
    let consent = |sources: &[&str], registry: bool| {
        let (store, sources) = (
            store.clone(),
            sources.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>(),
        );
        async move {
            store
                .consent_dependencies(
                    &alice.principal,
                    &alice.workspace,
                    asset,
                    (sources, registry),
                    CORRELATION,
                )
                .await
                .map_err(fail)
        }
    };
    let given = consent(&["osv", "kev"], false)
        .await?
        .map_err(|r| format!("{r:?}"))?;
    if (given.sources.as_slice(), given.registry, given.by_you)
        != (&["osv".to_owned(), "kev".to_owned()][..], false, true)
    {
        return Err(format!("the consent as given: {given:?}").into());
    }
    let nowhere = store
        .consent_dependencies(
            &alice.principal,
            &alice.workspace,
            "00000000-0000-4000-8000-000000000000",
            (vec!["osv".to_owned()], false),
            CORRELATION,
        )
        .await
        .map_err(fail)?;
    let mut owner = scratch.owner().await?;
    let bob = account(&mut owner).await?;
    let stranger = store
        .consent_dependencies(
            &bob.principal,
            &alice.workspace,
            asset,
            (vec!["osv".to_owned()], true),
            CORRELATION,
        )
        .await
        .map_err(fail)?;
    if (nowhere, stranger) != (Err(Refused::Unknown), Err(Refused::NotOwner)) {
        return Err("an unknown asset and a stranger are refused".into());
    }
    // The scan runs, with an inventory of five, and its worker asked four
    // questions, the first still being answered. The workspace's cache holds
    // stale and fresh answers from earlier scans, as does another workspace's.
    let body = r#"{"results":[{"vulns":[{"id":"GHSA-35jh-r3h4-6jhm"},{"id":"GHSA-35jh-r3h4-6jhm"}]},{"vulns":[{"id":"GHSA-xvch-5gv4-984h"}]}]}"#;
    sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
        "INSERT INTO nv_code_scan_inventories(scan_id, workspace_id, attempt, listed, kept)
         SELECT scan_id, workspace_id, 1, 5, 5 FROM nv_code_scans WHERE scan_id = '{scan}';
         INSERT INTO nv_code_scan_components(scan_id, workspace_id, attempt, ordinal, ecosystem, name, version, purl, source, direct, dev, path)
         SELECT scan_id, workspace_id, 1, c.ordinal, c.ecosystem, c.name, c.version, c.purl, c.source, c.direct, c.dev, 'package-lock.json'
           FROM nv_code_scans, (VALUES (0, 'npm', 'lodash', '4.17.20', 'pkg:npm/lodash@4.17.20', 'lock', true, false),
                                       (1, 'npm', 'minimist', '1.2.5', NULL, 'lock', false, true),
                                       (2, 'pypi', 'Foo_Bar', '1.0', NULL, 'pin', true, false),
                                       (3, 'npm', 'express', '^4.17.1', NULL, 'range', true, false),
                                       (4, 'packagist', 'monolog/monolog', '2.0.0', NULL, 'lock', true, false))
                AS c(ordinal, ecosystem, name, version, purl, source, direct, dev)
          WHERE scan_id = '{scan}';
         INSERT INTO nv_dependency_lookup_cache(workspace_id, source, request_key, fetched_at, expires_at, http_status, body, body_sha256)
         SELECT c.workspace, c.source, encode(sha256(convert_to(c.tag || g, 'UTF8')), 'hex'), now() - interval '2 days',
                now() + c.expires, 200, '{{}}', repeat('0', 64)
           FROM (VALUES ('{alice}'::uuid, 'osv', 'stale-', interval '-1 day', {stale}),
                        ('{alice}'::uuid, 'osv', 'fresh-', interval '1 day', 3),
                        ('{alice}'::uuid, 'deps_dev', 'stale-', interval '-1 day', 2),
                        ('{bob}'::uuid, 'osv', 'stale-', interval '-1 day', 2))
                AS c(workspace, source, tag, expires, n),
                generate_series(1, c.n) AS g;
         INSERT INTO nv_code_scan_lookups(lookup_id, scan_id, workspace_id, attempt, kind, source, request_key, subjects, status, from_cache,
                                          fetched_at, http_status, body_sha256, incomplete, asked_at)
         SELECT gen_random_uuid(), scan_id, workspace_id, attempts, q.kind, q.source, q.request_key, q.subjects, q.status, q.from_cache,
                now(), q.http_status, q.sha, q.incomplete, now() + q.after * interval '1 second'
           FROM nv_code_scans,
                (VALUES ('osv_query', 'osv', repeat('a', 64), ARRAY['npm/lodash@4.17.20', 'npm/minimist@1.2.5'], 'asking', NULL::boolean, NULL::integer,
                         NULL, ARRAY[]::text[], 0),
                        ('osv_query', 'osv', repeat('b', 64), ARRAY['pypi/Foo_Bar@1.0'], 'unavailable', false, NULL, NULL, ARRAY[]::text[], 1),
                        ('licence', 'deps_dev', repeat('c', 64), ARRAY['pypi/foo-bar@1.0'], 'checked', false, 200, repeat('d', 64), ARRAY[]::text[], 2),
                        ('registry', 'registry', repeat('e', 64), ARRAY['pypi/foo-bar'], 'checked', false, 200, repeat('f', 64), ARRAY[]::text[], 3))
                AS q(kind, source, request_key, subjects, status, from_cache, http_status, sha, incomplete, after)
          WHERE scan_id = '{scan}';",
        scan = first.scan,
        alice = alice.workspace,
        bob = bob.workspace,
        stale = EVICTED + 1,
    )))
    .execute(&mut owner)
    .await?;
    // OSV's answer to the first, recorded: kept in the cache for six hours,
    // which evicts up to EVICTED of the workspace's stale OSV answers and
    // nothing else, and what it named per subject kept on the lookup.
    let other = r#"{"results":[{},{}]}"#;
    let (sha, other_sha): (String, String) = sqlx::query_as(
        "SELECT encode(sha256(convert_to($1, 'UTF8')), 'hex'), encode(sha256(convert_to($2, 'UTF8')), 'hex')",
    )
    .bind(body)
    .bind(other)
    .fetch_one(&mut owner)
    .await?;
    let osv = |body: &str, sha: &str| Answer {
        status: "checked",
        from_cache: false,
        http_status: Some(200),
        body: Some(body.to_owned()),
        body_sha256: Some(sha.to_owned()),
        fetched_at: None,
        ttl_seconds: 6 * 3600,
        incomplete: vec!["npm/minimist@1.2.5".to_owned()],
        answered: vec![
            "GHSA-35jh-r3h4-6jhm".to_owned(),
            "GHSA-xvch-5gv4-984h".to_owned(),
        ],
    };
    let asking: String = sqlx::query_scalar(
        "SELECT lookup_id::text FROM nv_code_scan_lookups WHERE scan_id = $1::uuid AND status = 'asking'",
    )
    .bind(&first.scan)
    .fetch_one(&mut owner)
    .await?;
    let recorded = store
        .record_lookup(&asking, osv(body, &sha), CORRELATION)
        .await
        .map_err(fail)?;
    if recorded != Ok(Recorded::Kept) {
        return Err(format!("the running attempt's answer is kept: {recorded:?}").into());
    }
    // The scan then succeeds over a complete coverage.
    sqlx::query(
        "UPDATE nv_code_scans SET state = 'succeeded', reason = 'published', finished_at = now(), finding_count = 0, stage = 'finished',
                lease_owner = NULL, lease_digest = NULL, lease_expires_at = NULL,
                coverage = '{\"complete\": true, \"treeTruncated\": false, \"limits\": []}'::jsonb
          WHERE scan_id = $1::uuid",
    )
    .bind(&first.scan)
    .execute(&mut owner)
    .await?;
    let cached: Vec<(bool, String, bool, i64)> = sqlx::query_as(
        "SELECT workspace_id = $1::uuid, source, expires_at > now(), count(*) FROM nv_dependency_lookup_cache
          GROUP BY 1, 2, 3 ORDER BY 1, 2, 3",
    )
    .bind(&alice.workspace)
    .fetch_all(&mut owner)
    .await?;
    let rows = |own: bool, source: &str, fresh: bool, n: i64| (own, source.to_owned(), fresh, n);
    if cached
        != [
            rows(false, "osv", false, 2),
            rows(true, "deps_dev", false, 2),
            rows(true, "osv", false, 1),
            rows(true, "osv", true, 4),
        ]
    {
        return Err(format!(
            "{EVICTED} stale OSV answers of the workspace evicted, no other: {cached:?}"
        )
        .into());
    }
    let read_back = read().await?.map_err(|r| format!("{r:?}"))?;
    let scan = read_back.scan.as_ref().ok_or("the succeeded scan")?;
    if (
        scan.scan_id.as_str(),
        scan.commit_sha.as_str(),
        scan.coverage_complete,
        scan.inventory,
        scan.listed,
        scan.kept,
    ) != (first.scan.as_str(), COMMIT, true, true, 5, 5)
    {
        return Err(format!("the scan as read: {scan:?}").into());
    }
    let seen: Vec<_> = read_back
        .components
        .iter()
        .map(|c| {
            (
                c.name.as_str(),
                c.advisory.status,
                c.advisory.complete,
                c.advisories.clone(),
                c.licence.status,
                c.registry.status,
            )
        })
        .collect();
    let ghsa = |id: &str| vec![id.to_owned()];
    let expected = vec![
        (
            "lodash",
            "checked",
            true,
            ghsa("GHSA-35jh-r3h4-6jhm"),
            "not_asked",
            "quota_exhausted",
        ),
        (
            "minimist",
            "checked",
            false,
            ghsa("GHSA-xvch-5gv4-984h"),
            "not_asked",
            "quota_exhausted",
        ),
        (
            "Foo_Bar",
            "unavailable",
            false,
            Vec::new(),
            "checked",
            "checked",
        ),
        (
            "express",
            "quota_exhausted",
            false,
            Vec::new(),
            "not_asked",
            "quota_exhausted",
        ),
        (
            "monolog/monolog",
            "quota_exhausted",
            false,
            Vec::new(),
            "unsupported",
            "unsupported",
        ),
    ];
    if seen != expected {
        return Err(format!("each component's checks: {seen:?}").into());
    }
    let mut coverage: Vec<_> = read_back.coverage.iter().map(|(k, v)| (*k, *v)).collect();
    coverage.sort_unstable();
    if coverage
        != [
            ("checked", 2),
            ("incomplete", 1),
            ("quota_exhausted", 2),
            ("unavailable", 1),
        ]
    {
        return Err(format!("the advisory coverage: {coverage:?}").into());
    }
    let provenance: Vec<_> = read_back
        .lookups
        .iter()
        .map(|l| {
            (
                l.kind.as_str(),
                l.status.as_str(),
                l.fresh,
                l.expires_at.is_some(),
                l.subjects,
            )
        })
        .collect();
    if provenance
        != [
            ("osv_query", "checked", true, true, 2),
            ("osv_query", "unavailable", false, false, 1),
            ("licence", "checked", false, false, 1),
            ("registry", "checked", false, false, 1),
        ]
    {
        return Err(format!("each lookup's provenance: {provenance:?}").into());
    }
    let lodash = read_back.components.first().ok_or("lodash")?;
    if lodash.advisory.lookup_id.as_ref() != read_back.lookups.first().map(|l| &l.lookup_id) {
        return Err("a check names the lookup that answered it".into());
    }
    // Another scan in the workspace asks the same, and OSV's later answer
    // replaces the cached one. The succeeded scan reads what its own answer
    // named, so its read, and everything its BOM is built from, is as it
    // was; only its lookup is no longer the cached answer.
    let second = scan_of(
        &store,
        alice.clone(),
        first.connection.clone(),
        first.installation,
        102,
    )
    .await?;
    store
        .consent_dependencies(
            &alice.principal,
            &alice.workspace,
            &second.asset,
            (vec!["osv".to_owned()], false),
            CORRELATION,
        )
        .await
        .map_err(fail)?
        .map_err(|r| format!("{r:?}"))?;
    let asking: String = sqlx::query_scalar(
        "INSERT INTO nv_code_scan_lookups(lookup_id, scan_id, workspace_id, attempt, kind, source, request_key, subjects, status)
         SELECT gen_random_uuid(), scan_id, workspace_id, attempts, 'osv_query', 'osv', repeat('a', 64),
                ARRAY['npm/lodash@4.17.20', 'npm/minimist@1.2.5'], 'asking'
           FROM nv_code_scans WHERE scan_id = $1::uuid
         RETURNING lookup_id::text",
    )
    .bind(&second.scan)
    .fetch_one(&mut owner)
    .await?;
    let later = Answer {
        incomplete: Vec::new(),
        answered: Vec::new(),
        ..osv(other, &other_sha)
    };
    let recorded = store
        .record_lookup(&asking, later, CORRELATION)
        .await
        .map_err(fail)?;
    if recorded != Ok(Recorded::Kept) {
        return Err(format!("the other scan's answer is kept: {recorded:?}").into());
    }
    let replaced = read().await?.map_err(|r| format!("{r:?}"))?;
    let settled = |mut d: Dependencies| {
        for lookup in &mut d.lookups {
            (lookup.fresh, lookup.expires_at) = (false, None);
        }
        d
    };
    if settled(replaced.clone()) != settled(read_back.clone())
        || replaced
            .lookups
            .first()
            .map(|l| (l.fresh, l.expires_at.is_some()))
            != Some((false, false))
    {
        return Err(format!("a later answer changes only the freshness: {replaced:?}").into());
    }
    // Its first attempt published that inventory, then lapsed; the attempt
    // that succeeded kept none, so the scan has none.
    sqlx::query("UPDATE nv_code_scans SET attempts = 2 WHERE scan_id = $1::uuid")
        .bind(&first.scan)
        .execute(&mut owner)
        .await?;
    let retried = read().await?.map_err(|r| format!("{r:?}"))?;
    let scan = retried.scan.as_ref().ok_or("the succeeded scan")?;
    if (
        scan.inventory,
        scan.listed,
        scan.kept,
        retried.components.is_empty(),
    ) != (false, 0, 0, true)
    {
        return Err(format!("the succeeded attempt's inventory, none: {retried:?}").into());
    }
    let withdrawn = consent(&[], false).await?.map_err(|r| format!("{r:?}"))?;
    let latest = read().await?.map_err(|r| format!("{r:?}"))?.consent;
    if !withdrawn.sources.is_empty() || latest != Some(withdrawn) {
        return Err("a withdrawal is the asset's latest consent".into());
    }
    let audited: Vec<(String, String)> = sqlx::query_as(
        "SELECT decision, reason FROM nv_asset_audit WHERE stage = 'dependency_consent' AND asset_id = $1::uuid ORDER BY at, reason",
    )
    .bind(asset)
    .fetch_all(&mut owner)
    .await?;
    owner.close().await?;
    let row = |reason: &str| ("record".to_owned(), reason.to_owned());
    if audited != [row("granted"), row("withdrawn")] {
        return Err(format!("each consent audited, refusals not: {audited:?}").into());
    }
    scratch.drop().await
}

/// What changed in an asset's tree between its two latest succeeded scans
/// (NX-6, D1a): not known before two scans succeeded, nor while either
/// listing is missing or truncated; then the two listings joined on path,
/// each path added, removed or modified counted exactly and the first named
/// in byte order, an entry whose content the store keeps not (a symbolic
/// link) set apart as uncompared. Only the owner reads it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_owner_reads_what_changed_between_two_listed_trees() -> Outcome {
    use nv_authority_pg::changes::{PATHS, Paths};
    const LATER: &str = "00000000-0000-4000-8000-0000000000d1";
    const NEWEST: &str = "00000000-0000-4000-8000-0000000000d2";
    const ENDED: &str = "00000000-0000-4000-8000-0000000000d3";
    let mut scratch = Scratch::new().await?;
    let store = writer(&mut scratch, PATIENT).await?;
    let first = ready(&store, &scratch, 2700).await?;
    let (alice, asset) = (&first.owner, first.asset.as_str());
    let since = |from: Option<&'static str>| {
        let store = store.clone();
        async move {
            store
                .tree_changes(&alice.principal, &alice.workspace, asset, from)
                .await
                .map_err(fail)
        }
    };
    let read = || async {
        since(None)
            .await?
            .map_err(|r| Failure::from(format!("{r:?}")))
    };
    let mut owner = scratch.owner().await?;
    let sql = |text: String| sqlx::raw_sql(sqlx::AssertSqlSafe(text));
    // The first scan succeeds over a listed, whole tree.
    sql(format!(
        "UPDATE nv_code_scans SET state = 'succeeded', reason = 'published', finished_at = now(), finding_count = 0, stage = 'finished',
                lease_owner = NULL, lease_digest = NULL, lease_expires_at = NULL, listed_at = now(), tree_truncated = false,
                coverage = '{{\"complete\": true, \"treeTruncated\": false, \"limits\": []}}'::jsonb
          WHERE scan_id = '{scan}';
         INSERT INTO nv_code_scan_files(scan_id, workspace_id, path, kind, blob_sha, size)
         SELECT scan_id, workspace_id, f.path, f.kind, f.sha, f.size
           FROM nv_code_scans,
                (VALUES ('a.txt', 'blob', repeat('a', 40), 1), ('gone.txt', 'blob', repeat('b', 40), 1),
                        ('link', 'symlink', NULL, NULL), ('same.txt', 'blob', repeat('c', 40), 1), ('zz.key', 'blob', repeat('c', 40), 1),
                        ('kind', 'blob', repeat('d', 40), 1)) AS f(path, kind, sha, size)
          WHERE scan_id = '{scan}'
         UNION ALL
         SELECT scan_id, workspace_id, 'mod/' || lpad(n::text, 3, '0'), 'blob', repeat('e', 40), 1
           FROM nv_code_scans, generate_series(1, {PATHS} + 1) AS n WHERE scan_id = '{scan}';",
        scan = first.scan
    ))
    .execute(&mut owner)
    .await?;
    let alone = read().await?;
    if (alone.status, alone.reason, alone.from.is_some())
        != ("unknown", Some("fewer_than_two_scans"), false)
        || alone.to.as_ref().map(|s| s.scan_id.as_str()) != Some(first.scan.as_str())
        || alone.changes.is_some()
    {
        return Err(format!("one scan is not a change: {alone:?}").into());
    }
    // A later scan of another commit succeeds after it, its tree not listed.
    sql(format!(
        "INSERT INTO nv_code_scans
         SELECT (jsonb_populate_record(NULL::nv_code_scans, to_jsonb(s) || jsonb_build_object(
                   'scan_id', '{LATER}', 'idempotency_key', 'later-scan-0001', 'commit_sha', repeat('2', 40),
                   'listed_at', NULL, 'tree_truncated', NULL, 'finished_at', now() + interval '1 minute'))).*
           FROM nv_code_scans s WHERE scan_id = '{scan}';",
        scan = first.scan
    ))
    .execute(&mut owner)
    .await?;
    let unlisted = read().await?;
    // Listed, but truncated by GitHub.
    sql(format!(
        "UPDATE nv_code_scans SET listed_at = now(), tree_truncated = true WHERE scan_id = '{LATER}';
         INSERT INTO nv_code_scan_files(scan_id, workspace_id, path, kind, blob_sha, size)
         SELECT '{LATER}'::uuid, workspace_id, f.path, f.kind, f.sha, f.size
           FROM nv_code_scans,
                (VALUES ('a.txt', 'blob', repeat('f', 40), 1), ('new.txt', 'blob', repeat('b', 40), 1),
                        ('Z.txt', 'blob', repeat('b', 40), 1), ('link', 'symlink', NULL, NULL), ('zz.key', 'blob', repeat('d', 40), 1),
                        ('.github/workflows/ci.yml', 'blob', repeat('b', 40), 1), ('deploy/Site.PEM', 'blob', repeat('b', 40), 1),
                        ('docs/key.md', 'blob', repeat('b', 40), 1),
                        ('same.txt', 'blob', repeat('c', 40), 1), ('kind', 'symlink', NULL, NULL)) AS f(path, kind, sha, size)
          WHERE scan_id = '{scan}'
         UNION ALL
         SELECT '{LATER}'::uuid, workspace_id, 'mod/' || lpad(n::text, 3, '0'), 'blob', repeat('f', 40), 1
           FROM nv_code_scans, generate_series(1, {PATHS} + 1) AS n WHERE scan_id = '{scan}';",
        scan = first.scan
    ))
    .execute(&mut owner)
    .await?;
    let truncated = read().await?;
    let reasons = [&unlisted, &truncated].map(|c| (c.status, c.reason, c.changes.is_some()));
    if reasons
        != [
            ("unknown", Some("listing_missing"), false),
            ("unknown", Some("listing_truncated"), false),
        ]
    {
        return Err(format!("a partial tree is not counted: {reasons:?}").into());
    }
    sql(format!(
        "UPDATE nv_code_scans SET tree_truncated = false WHERE scan_id = '{LATER}';"
    ))
    .execute(&mut owner)
    .await?;
    let compared = read().await?;
    let named = |paths: &[&str]| paths.iter().map(|p| (*p).to_owned()).collect::<Vec<_>>();
    let mut modified = named(&["a.txt", "kind"]);
    modified.extend((1..=PATHS - 2).map(|n| format!("mod/{n:03}")));
    let ends = (
        compared.from.as_ref().map(|s| s.scan_id.as_str()),
        compared
            .to
            .as_ref()
            .map(|s| (s.scan_id.as_str(), s.commit_sha.as_str())),
    );
    let later_commit = "2".repeat(40);
    if (compared.status, compared.reason, ends)
        != (
            "compared",
            None,
            (
                Some(first.scan.as_str()),
                Some((LATER, later_commit.as_str())),
            ),
        )
    {
        return Err(format!("the two latest scans, earlier first: {compared:?}").into());
    }
    let diff = compared.changes.ok_or("what changed")?;
    let expected = [
        // Said of the name alone, in any case of its letters.
        Paths {
            count: 5,
            workflows: 1,
            credential_names: 1,
            paths: named(&[
                ".github/workflows/ci.yml",
                "Z.txt",
                "deploy/Site.PEM",
                "docs/key.md",
                "new.txt",
            ]),
        },
        // With the file the first scan was admitted over.
        Paths {
            count: 2,
            paths: named(&["a.js", "gone.txt"]),
            ..Paths::default()
        },
        // The key is past the paths named, and counted.
        Paths {
            count: PATHS + 4,
            credential_names: 1,
            paths: modified,
            ..Paths::default()
        },
        Paths {
            count: 1,
            paths: named(&["link"]),
            ..Paths::default()
        },
    ];
    let found = [diff.added, diff.removed, diff.modified, diff.uncompared];
    if found != expected {
        return Err(
            format!("added, removed, modified (the first named), uncompared: {found:?}").into(),
        );
    }
    // A third scan of the same tree: it changed nothing since the one before
    // it, and since the first, named, all of the above.
    sql(format!(
        "INSERT INTO nv_code_scans
         SELECT (jsonb_populate_record(NULL::nv_code_scans, to_jsonb(s) || jsonb_build_object(
                   'scan_id', '{NEWEST}', 'idempotency_key', 'newest-scan-0001', 'finished_at', s.finished_at + interval '1 minute'))).*
           FROM nv_code_scans s WHERE scan_id = '{LATER}';
         INSERT INTO nv_code_scan_files(scan_id, workspace_id, path, kind, blob_sha, size)
         SELECT '{NEWEST}'::uuid, workspace_id, path, kind, blob_sha, size FROM nv_code_scan_files WHERE scan_id = '{LATER}';
         INSERT INTO nv_code_scans
         SELECT (jsonb_populate_record(NULL::nv_code_scans, to_jsonb(s) || jsonb_build_object(
                   'scan_id', '{ENDED}', 'idempotency_key', 'ended-scan-0001', 'state', 'failed', 'reason', 'worker_failed',
                   'finding_count', NULL, 'coverage', NULL))).*
           FROM nv_code_scans s WHERE scan_id = '{LATER}';"
    ))
    .execute(&mut owner)
    .await?;
    let counts = |c: &nv_authority_pg::changes::TreeChanges| {
        c.changes
            .as_ref()
            .map(|d| [&d.added, &d.removed, &d.modified, &d.uncompared].map(|paths| paths.count))
    };
    let again = read().await?;
    // The two entries that are symbolic links on both sides.
    assert_eq!(counts(&again), Some([0, 0, 0, 2]));
    let first_id: &'static str = Box::leak(first.scan.clone().into_boxed_str());
    let whole = since(Some(first_id)).await?.map_err(fail)?;
    assert_eq!(
        whole.from.as_ref().map(|side| side.scan_id.as_str()),
        Some(first_id)
    );
    assert_eq!(
        whole.to.as_ref().map(|side| side.scan_id.as_str()),
        Some(NEWEST)
    );
    assert_eq!(counts(&whole), Some([5, 2, PATHS + 4, 1]));
    // Not a succeeded scan of this asset before its latest: unknown, as one that never was.
    let elsewhere = ready(&store, &scratch, 2701).await?;
    let foreign: &'static str = Box::leak(elsewhere.scan.clone().into_boxed_str());
    for named in [
        NEWEST,
        ENDED,
        foreign,
        "00000000-0000-4000-8000-000000000000",
    ] {
        assert_eq!(
            since(Some(named)).await?.err(),
            Some(Refused::Unknown),
            "{named}"
        );
    }
    let bob = account(&mut owner).await?;
    let stranger = store
        .tree_changes(&bob.principal, &alice.workspace, asset, None)
        .await
        .map_err(fail)?;
    let nowhere = store
        .tree_changes(
            &alice.principal,
            &alice.workspace,
            "00000000-0000-4000-8000-000000000000",
            None,
        )
        .await
        .map_err(fail)?;
    if (stranger.err(), nowhere.err()) != (Some(Refused::NotOwner), Some(Refused::Unknown)) {
        return Err("a stranger and an unknown asset are refused".into());
    }
    scratch.drop().await
}

/// The template's asset scanned again `n` hours later, whole or not, under
/// these rules and this credential scheme, if any, holding these findings:
/// one whose id starts with `s` is a committed credential.
async fn scanned(
    owner: &mut PgConnection,
    template: &str,
    n: u32,
    complete: bool,
    (rules, scheme): (&str, Option<&str>),
    ids: &[&str],
) -> Outcome {
    let scan = format!("00000000-0000-4000-8000-0000000002{n:02}");
    sqlx::query(
        "INSERT INTO nv_code_scans
         SELECT (jsonb_populate_record(NULL::nv_code_scans, to_jsonb(s) || jsonb_build_object(
                   'scan_id', $2, 'idempotency_key', 'history-' || $2, 'ruleset_digest', $3, 'finding_count', cardinality($5::text[]),
                   'coverage', jsonb_build_object('complete', $4, 'limits', '[]'::jsonb, 'change', '{}'::jsonb, 'waived', 'listed')
                               || CASE WHEN $7::text IS NULL THEN '{}'::jsonb ELSE jsonb_build_object('secrets', jsonb_build_object('scheme', $7::text)) END,
                   'finished_at', timestamptz '2026-01-01T00:00:00Z' + make_interval(hours => $6)))).*
           FROM nv_code_scans s WHERE scan_id = $1::uuid",
    )
    .bind(template)
    .bind(&scan)
    .bind(rules)
    .bind(complete)
    .bind(ids)
    .bind(i32::try_from(n)?)
    .bind(scheme)
    .execute(&mut *owner)
    .await?;
    sqlx::query(
        "INSERT INTO nv_code_scan_findings(scan_id, workspace_id, finding_id, asset_id, commit_sha, engine_version, ruleset,
                                           rule_id, category, severity, verdict, title, why, fix, path, line)
         SELECT s.scan_id, s.workspace_id, f.id, s.asset_id, s.commit_sha, s.engine_version, s.ruleset,
                CASE WHEN f.id LIKE 's%' THEN 'SCR-001' ELSE 'SEC-011' END, CASE WHEN f.id LIKE 's%' THEN 'secrets' ELSE 'injection' END,
                CASE WHEN f.id = 'a' THEN 'critical' ELSE 'warning' END, 'confirmed', 't', '', '', 'a.js', 1
           FROM nv_code_scans s, unnest($2::text[]) AS f(id) WHERE s.scan_id = $1::uuid",
    )
    .bind(&scan)
    .bind(ids)
    .execute(&mut *owner)
    .await?;
    Ok(())
}

/// What a source says of a dependency is compared only between scans that
/// heard it: where OSV, deps.dev or a registry was not asked, or left a
/// question unanswered, nothing it would have shown is gone, and what it shows
/// next is not new. What is read in the code is compared as before.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_dependency_is_compared_only_with_a_scan_that_asked_its_source() -> Outcome {
    const SOURCES: [&str; 3] = [
        "dependency_advisories_not_checked",
        "dependency_licences_incomplete",
        "dependency_registry_not_checked",
    ];
    let mut scratch = Scratch::new().await?;
    let store = writer(&mut scratch, PATIENT).await?;
    let first = ready(&store, &scratch, 2712).await?;
    let (mut owner, mut older) = (scratch.owner().await?, scratch.owner().await?);
    sqlx::query(
        "UPDATE nv_code_scans SET state = 'succeeded', reason = 'published', finished_at = '2026-01-01T00:00:00Z', finding_count = 0,
                stage = 'finished', lease_owner = NULL, lease_digest = NULL, lease_expires_at = NULL, ruleset_digest = $2,
                coverage = '{\"complete\": true, \"limits\": []}'::jsonb
          WHERE scan_id = $1::uuid",
    )
    .bind(&first.scan)
    .bind(RULESET)
    .execute(&mut owner)
    .await?;
    let mut scan = async |n: u32, limits: &[&str], ids: &[&str]| -> Outcome {
        scanned(&mut owner, &first.scan, n, true, (RULESET, None), ids).await?;
        sqlx::query("UPDATE nv_code_scans SET coverage = jsonb_set(coverage, '{limits}', to_jsonb($2::text[])) WHERE scan_id = $1::uuid")
            .bind(format!("00000000-0000-4000-8000-0000000002{n:02}"))
            .bind(limits)
            .execute(&mut owner)
            .await?;
        sqlx::query(
            "UPDATE nv_code_scan_findings SET rule_id = CASE left(finding_id, 3) WHEN 'osv' THEN 'DEP-003' WHEN 'lic' THEN 'LIC-002' WHEN 'reg' THEN 'DEP-001' ELSE rule_id END
              WHERE workspace_id = $1::uuid",
        )
        .bind(&first.owner.workspace)
        .execute(&mut owner)
        .await?;
        Ok(())
    };
    let read = async || {
        let standing = store
            .findings(
                &first.owner.principal,
                &first.owner.workspace,
                Some(&first.asset),
            )
            .await
            .map_err(fail)?
            .map_err(fail)?;
        let mut said: Vec<String> = standing
            .tracked
            .iter()
            .map(|one| format!("{} {}", one.finding.finding_id, one.trend))
            .chain(standing.resolved.iter().map(|one| {
                let hour = one.not_found_at.as_deref().and_then(|at| at.get(11..13));
                format!(
                    "{} {} {}",
                    one.finding_id,
                    one.state,
                    hour.unwrap_or("never")
                )
            }))
            .collect();
        said.sort();
        Ok::<_, Failure>(said)
    };
    // A result of a release that could not say whether licences and registries were asked: nothing is made of it.
    scan(1, &[], &["code0", "lic0", "osv0", "reg0"]).await?;
    scan(2, &[], &[]).await?;
    sqlx::query(
        "UPDATE nv_code_scans SET coverage = coverage - 'change' WHERE workspace_id = $1::uuid",
    )
    .bind(&first.owner.workspace)
    .execute(&mut older)
    .await?;
    assert_eq!(
        read().await?,
        [
            "code0 no_longer_found 02",
            "lic0 not_seen never",
            "osv0 no_longer_found 02",
            "reg0 not_seen never"
        ]
    );
    sqlx::query("DELETE FROM nv_code_scans WHERE workspace_id = $1::uuid AND scan_id <> $2::uuid")
        .bind(&first.owner.workspace)
        .bind(&first.scan)
        .execute(&mut older)
        .await?;
    scan(1, &[], &["code1", "lic1", "osv1", "reg1"]).await?;
    scan(2, &SOURCES, &[]).await?;
    assert_eq!(
        read().await?,
        [
            "code1 no_longer_found 02",
            "lic1 not_seen never",
            "osv1 not_seen never",
            "reg1 not_seen never"
        ]
    );
    scan(3, &[], &["code2", "lic2", "osv2", "reg2"]).await?;
    assert_eq!(
        read().await?,
        [
            "code1 no_longer_found 02",
            "code2 new",
            "lic1 no_longer_found 03",
            "lic2 first_reported",
            "osv1 no_longer_found 03",
            "osv2 first_reported",
            "reg1 no_longer_found 03",
            "reg2 first_reported"
        ],
        "gone since the first scan that heard the source"
    );
    scan(4, &[], &["lic3", "osv3", "reg3"]).await?;
    let last = read().await?;
    assert!(
        [
            "lic3 new",
            "osv3 new",
            "reg3 new",
            "osv2 no_longer_found 04"
        ]
        .iter()
        .all(|one| last.contains(&(*one).to_owned())),
        "{last:?}"
    );
    older.close().await?;
    owner.close().await?;
    scratch.drop().await
}

/// A credential's id is made under the scan's scheme (ADR-120): a scan under
/// another key or other detectors names every credential anew, so what the
/// one before held is never said to be gone, nor what it names to be new.
/// Every other finding is compared as before.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_credential_is_compared_only_under_its_own_scheme() -> Outcome {
    const KEYED: &str = "xs1:0a1b2c3d:r4:e3:p1";
    let mut scratch = Scratch::new().await?;
    let store = writer(&mut scratch, PATIENT).await?;
    let first = ready(&store, &scratch, 2711).await?;
    let mut owner = scratch.owner().await?;
    sqlx::query(
        "UPDATE nv_code_scans SET state = 'succeeded', reason = 'published', finished_at = '2026-01-01T00:00:00Z', finding_count = 0,
                stage = 'finished', lease_owner = NULL, lease_digest = NULL, lease_expires_at = NULL, ruleset_digest = $2,
                coverage = '{\"complete\": true, \"limits\": []}'::jsonb
          WHERE scan_id = $1::uuid",
    )
    .bind(&first.scan)
    .bind(RULESET)
    .execute(&mut owner)
    .await?;
    let read = || async {
        let standing = store
            .findings(
                &first.owner.principal,
                &first.owner.workspace,
                Some(&first.asset),
            )
            .await
            .map_err(fail)?
            .map_err(fail)?;
        let tracked: Vec<String> = standing
            .tracked
            .iter()
            .map(|one| format!("{} {}", one.finding.finding_id, one.trend))
            .collect();
        let mut gone: Vec<String> = standing
            .resolved
            .iter()
            .map(|one| format!("{} {}", one.finding_id, one.state))
            .collect();
        // At one place they come in the database's own text order, which a hyphen moves from one locale to another.
        gone.sort();
        Ok::<_, Failure>((tracked, gone))
    };
    let mut scan = async |n: u32, scheme: Option<&str>, ids: &[&str]| {
        scanned(&mut owner, &first.scan, n, true, (RULESET, scheme), ids).await
    };
    scan(1, None, &["b", "c", "s-by-place"]).await?;
    // The key turned on: the same credential under another name.
    scan(2, Some(KEYED), &["c", "n", "s1", "s2"]).await?;
    let (tracked, gone) = read().await?;
    assert_eq!(
        tracked,
        [
            "c persisting",
            "n new",
            "s1 first_reported",
            "s2 first_reported"
        ]
    );
    assert_eq!(gone, ["b no_longer_found", "s-by-place rules_changed"]);
    // Under one scheme a credential goes, and comes, as any finding does.
    scan(3, Some(KEYED), &["c", "s2", "s3"]).await?;
    let (tracked, gone) = read().await?;
    assert_eq!(tracked, ["c persisting", "s2 persisting", "s3 new"]);
    assert_eq!(
        gone,
        [
            "b no_longer_found",
            "n no_longer_found",
            "s-by-place rules_changed",
            "s1 no_longer_found"
        ]
    );
    // Another key, and the key taken away: neither proves a credential removed.
    for (n, scheme) in [(4, Some("xs1:ffffffff:r4:e3:p1")), (5, None)] {
        scan(n, scheme, &["c", "s9"]).await?;
        let (tracked, gone) = read().await?;
        assert_eq!(
            tracked.iter().map(String::as_str).collect::<Vec<_>>(),
            if n == 4 {
                ["c persisting", "s9 first_reported"]
            } else {
                ["c persisting", "s9 persisting"]
            }
        );
        assert!(
            gone.contains(&"s2 rules_changed".to_owned())
                && gone.contains(&"s3 rules_changed".to_owned()),
            "{gone:?}"
        );
    }
    // The first key again: its names are known, and nothing says the credential left.
    scan(6, Some(KEYED), &["c", "s2"]).await?;
    assert_eq!(read().await?.0, ["c persisting", "s2 first_reported"]);
    // A pass that lists others than the last did: what both hold stands, and the rest is neither new nor gone.
    scan(7, Some("xs1:0a1b2c3d:r4:e3:p2"), &["c", "s2", "s7"]).await?;
    assert_eq!(
        read().await?.0,
        ["c persisting", "s2 persisting", "s7 first_reported"]
    );
    scan(8, Some("xs1:0a1b2c3d:r4:e3:p3"), &["c"]).await?;
    let (_, gone) = read().await?;
    assert!(gone.contains(&"s7 rules_changed".to_owned()), "{gone:?}");
    owner.close().await?;
    scratch.drop().await
}

/// What an asset's earlier scans say of a finding (NX-6, B1): new and no
/// longer found only by scans that read the whole commit under the same
/// rules, so a partial scan, or one under other rules, never makes a
/// finding fixed or new. An answer cut to its room keeps the most severe
/// findings and every asset, and says it was cut.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_earlier_scan_makes_a_finding_new_or_gone_only_when_it_could_have_seen_it() -> Outcome {
    const OTHER: &str = "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd";
    let mut scratch = Scratch::new().await?;
    let store = writer(&mut scratch, PATIENT).await?;
    let first = ready(&store, &scratch, 2710).await?;
    let mut owner = scratch.owner().await?;
    // The template: a succeeded scan of long ago, which itself found nothing.
    sqlx::query(
        "UPDATE nv_code_scans SET state = 'succeeded', reason = 'published', finished_at = '2026-01-01T00:00:00Z', finding_count = 0,
                stage = 'finished', lease_owner = NULL, lease_digest = NULL, lease_expires_at = NULL, ruleset_digest = $2,
                coverage = '{\"complete\": true, \"limits\": []}'::jsonb
          WHERE scan_id = $1::uuid",
    )
    .bind(&first.scan)
    .bind(RULESET)
    .execute(&mut owner)
    .await?;
    let mut succeed = async |n: u32, complete: bool, rules: &str, ids: &[&str]| {
        scanned(&mut owner, &first.scan, n, complete, (rules, None), ids).await
    };
    let read = || {
        let (store, one) = (store.clone(), &first);
        async move {
            store
                .findings(&one.owner.principal, &one.owner.workspace, Some(&one.asset))
                .await
                .map_err(fail)?
                .map_err(fail)
        }
    };
    let trends = |standing: &nv_authority_pg::findings::Standing| -> Vec<(String, String)> {
        standing
            .tracked
            .iter()
            .map(|one| (one.finding.finding_id.clone(), one.trend.clone()))
            .collect()
    };
    let gone = |standing: &nv_authority_pg::findings::Standing| -> Vec<String> {
        standing
            .resolved
            .iter()
            .map(|one| {
                let hour = |at: &str| at.get(11..13).unwrap_or("?").to_owned();
                format!(
                    "{} {} {}-{} {}",
                    one.finding_id,
                    one.state,
                    hour(&one.first_seen),
                    hour(&one.last_seen),
                    one.not_found_at.as_deref().map_or("never".to_owned(), hour)
                )
            })
            .collect()
    };
    let said = |pairs: &[(&str, &str)]| -> Vec<(String, String)> {
        pairs
            .iter()
            .map(|(id, trend)| ((*id).to_owned(), (*trend).to_owned()))
            .collect()
    };
    succeed(1, true, RULESET, &["a", "b", "c", "d", "e"]).await?;
    succeed(2, false, RULESET, &["a", "c", "d"]).await?;
    let partial = read().await?;
    assert_eq!(
        gone(&partial),
        ["b not_seen 01-01 never", "e not_seen 01-01 never"]
    );
    succeed(3, true, RULESET, &["a", "c", "d"]).await?;
    succeed(4, true, RULESET, &["a", "c", "e", "n"]).await?;
    let whole = read().await?;
    assert_eq!(
        trends(&whole),
        said(&[
            ("a", "persisting"),
            ("c", "persisting"),
            ("e", "returned"),
            ("n", "new")
        ])
    );
    assert_eq!(
        gone(&whole),
        ["b no_longer_found 01-01 03", "d no_longer_found 01-03 04"],
        "gone since the first scan that read everything without it, not since the partial one"
    );
    // Other rules: what they do not report is not said to be gone, and what they first report is not said to be new.
    succeed(5, true, OTHER, &["a", "o"]).await?;
    let other = read().await?;
    assert_eq!(
        trends(&other),
        said(&[("a", "persisting"), ("o", "first_reported")])
    );
    assert_eq!(
        gone(&other),
        [
            "b no_longer_found 01-01 03",
            "c rules_changed 01-04 never",
            "d no_longer_found 01-03 04",
            "e rules_changed 01-04 never",
            "n rules_changed 04-04 never"
        ]
    );
    succeed(6, false, RULESET, &["a", "p"]).await?;
    let last = read().await?;
    assert_eq!(
        trends(&last),
        said(&[("a", "persisting"), ("p", "first_reported")])
    );
    assert!(
        gone(&last).contains(&"o not_seen 05-05 never".to_owned())
            && gone(&last).contains(&"b no_longer_found 01-01 03".to_owned()),
        "{:?}",
        gone(&last)
    );
    // Cut to its room.
    let ample = 1024 * 1024;
    assert_eq!(last.clone().within(ample), last);
    let whole_size = serde_json::to_vec(&last)?.len();
    let cut = last.clone().within(whole_size.saturating_sub(600));
    assert!(serde_json::to_vec(&cut)?.len() < whole_size);
    assert!(cut.tracked_truncated || cut.resolved_truncated);
    assert_eq!(
        trends(&cut).first(),
        Some(&("a".to_owned(), "persisting".to_owned())),
        "the most severe is kept"
    );
    let none = last.clone().within(0);
    assert_eq!(
        (
            none.tracked.len(),
            none.resolved.len(),
            none.tracked_truncated,
            none.resolved_truncated
        ),
        (0, 0, true, true)
    );
    assert_eq!(none.assets, last.assets, "every asset stays");
    // Scans of before NX-9 left out what the repository waives, without a word and under the same digest. So of what such a
    // one lacks nothing is said: not that it is gone, nor, where the next has it, that it is new or came back.
    succeed(7, true, RULESET, &["a", "r", "x"]).await?;
    succeed(8, true, RULESET, &["a"]).await?;
    succeed(9, true, RULESET, &["a", "r", "w"]).await?;
    for (silent, [back, fresh], went) in [
        ("none", ["returned", "new"], "x no_longer_found 07-07 08"),
        ("07", ["returned", "new"], "x no_longer_found 07-07 08"),
        (
            "0[78]",
            ["first_reported", "first_reported"],
            "x no_longer_found 07-07 09",
        ),
        (
            "0[789]",
            ["first_reported", "first_reported"],
            "x rules_changed 07-07 never",
        ),
    ] {
        sqlx::query(
            "UPDATE nv_code_scans SET coverage = coverage - 'waived' WHERE scan_id::text ~ ($1 || '$')",
        )
        .bind(silent)
        .execute(&mut owner)
        .await?;
        let standing = read().await?;
        assert_eq!(
            trends(&standing),
            said(&[("a", "persisting"), ("r", back), ("w", fresh)]),
            "{silent}"
        );
        assert!(
            gone(&standing).contains(&went.to_owned()),
            "{silent}: {:?}",
            gone(&standing)
        );
    }
    owner.close().await?;
    scratch.drop().await
}

/// One finding at `a.js:1`, named `id`.
fn finding(id: &str) -> Finding {
    Finding {
        finding_id: id.to_owned(),
        rule_id: "SEC-011".to_owned(),
        category: "injection".to_owned(),
        severity: "critical".to_owned(),
        verdict: "confirmed".to_owned(),
        title: "t".to_owned(),
        why: String::new(),
        fix: String::new(),
        path: Some("a.js".to_owned()),
        line: Some(1),
        evidence: None,
        advisories: Vec::new(),
        advisory_binding: None,
    }
}

/// The scan reads its one file and publishes the finding `id`, as the judge allows.
async fn read_and_publish(store: &AssetStore, ready: &Ready, id: &str) -> Result<Verdict, Failure> {
    read_blob(store, &ready.scan, &ready.lease).await?;
    let read_one = serde_json::json!({
        "filesInTree": 1, "eligible": 1, "read": 1, "unreadable": 0, "skipped": {},
        "treeTruncated": false, "complete": true, "limits": []
    });
    store
        .publish_scan(
            &ready.scan,
            &ready.lease,
            RULESET,
            vec![finding(id)],
            read_one,
            publishing,
            CORRELATION,
        )
        .await
        .map_err(fail)?
        .map_err(fail)
}

/// What a change by anyone would move, read as the owner: every scan's state
/// and stop request, every grant, every connection's state, epoch and
/// revision, the decisions and the recorded (not refused) audit.
async fn snapshot(scratch: &Scratch) -> Result<String, Failure> {
    let mut owner = scratch.owner().await?;
    let seen: String = sqlx::query_scalar(
        "SELECT concat_ws(' | ',
           (SELECT string_agg(scan_id || ':' || state || ':' || cancel_requested, ',' ORDER BY scan_id) FROM nv_code_scans),
           (SELECT string_agg(authority_id || ':' || state || ':' || epoch, ',' ORDER BY authority_id) FROM nv_asset_grants),
           (SELECT string_agg(connection_id || ':' || state || ':' || epoch || ':' || revision, ',' ORDER BY connection_id)
              FROM nv_asset_connections),
           (SELECT count(*) FROM nv_code_finding_decisions),
           (SELECT count(*) FROM nv_asset_audit WHERE decision = 'record'))",
    )
    .fetch_one(&mut owner)
    .await?;
    owner.close().await?;
    Ok(seen)
}

/// Another workspace's member acts on one workspace's ids: naming that
/// workspace it is not an owner of, then naming its own, where the ids are
/// unknown. Every call is refused and nothing the owner holds moves. A
/// finding of one asset is not decided under another of the same workspace.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn another_workspace_changes_nothing() -> Outcome {
    let mut scratch = Scratch::new().await?;
    let store = writer(&mut scratch, PATIENT).await?;
    let (alice, connection) = bound(&store, &scratch, 2700, &[101, 102, 103]).await?;
    let alpha = scan_of(&store, alice.clone(), connection.clone(), 2700, 101).await?;
    assert_eq!(
        read_and_publish(&store, &alpha, "f-alpha").await?,
        Verdict::Go
    );
    let beta = scan_of(&store, alice.clone(), connection.clone(), 2700, 102).await?;
    assert_eq!(
        read_and_publish(&store, &beta, "f-beta").await?,
        Verdict::Go
    );
    let running = scan_of(&store, alice.clone(), connection.clone(), 2700, 103).await?;
    let decide = |principal: String,
                  workspace: String,
                  asset: String,
                  id: &'static str,
                  key: &'static str| {
        let store = store.clone();
        async move {
            store
                .decide_finding(
                    &principal,
                    &workspace,
                    Decide {
                        asset_id: &asset,
                        finding_id: id,
                        disposition: "false_positive",
                        reason: "x",
                        expires_at: None,
                        idempotency_key: key,
                    },
                    CORRELATION,
                )
                .await
                .map(|outcome| outcome.map(|_| ()))
                .map_err(fail)
        }
    };
    decide(
        alice.principal.clone(),
        alice.workspace.clone(),
        alpha.asset.clone(),
        "f-alpha",
        "decide-alpha-0001",
    )
    .await?
    .map_err(fail)?;
    let mut owner = scratch.owner().await?;
    let bob = account(&mut owner).await?;
    owner.close().await?;
    let before = snapshot(&scratch).await?;

    for (workspace, refused) in [
        (&alice.workspace, Refused::NotOwner),
        (&bob.workspace, Refused::Unknown),
    ] {
        let (p, w) = (bob.principal.as_str(), workspace.as_str());
        let said = format!("{refused:?}");
        assert_eq!(
            store.cancel_scan(p, w, &running.scan, CORRELATION).await,
            Ok(Err(refused)),
            "cancel ({said})"
        );
        assert_eq!(
            store.deselect(p, w, &alpha.asset, CORRELATION).await,
            Ok(Err(refused)),
            "deselect ({said})"
        );
        assert_eq!(
            store.disconnect(p, w, &connection, CORRELATION).await,
            Ok(Err(refused)),
            "disconnect ({said})"
        );
        assert_eq!(
            store.select(p, w, &alpha.asset, CORRELATION).await,
            Ok(Err(refused)),
            "select ({said})"
        );
        assert_eq!(
            decide(
                bob.principal.clone(),
                workspace.clone(),
                alpha.asset.clone(),
                "f-alpha",
                "decide-bob-0001"
            )
            .await?,
            Err(refused),
            "decide ({said})"
        );
        // Its own workspace has no such asset: the list of its scans is empty.
        let scans = store.scans(p, w, &alpha.asset).await.map_err(fail)?;
        assert!(
            matches!(&scans, Err(r) if *r == refused)
                || (refused == Refused::Unknown && matches!(&scans, Ok(none) if none.is_empty())),
            "scans ({said}): {scans:?}"
        );
        assert_eq!(
            store.scan(p, w, &alpha.scan).await.map_err(fail)?.err(),
            Some(refused),
            "scan ({said})"
        );
        let standing = store
            .findings(p, w, Some(&alpha.asset))
            .await
            .map_err(fail)?;
        assert!(
            matches!(&standing, Err(r) if *r == refused)
                || (refused == Refused::Unknown
                    && matches!(&standing, Ok(none) if none.tracked.is_empty()
                        && none.resolved.is_empty()
                        && none.assets.is_empty()
                        && none.assets_scanned == 0)),
            "findings ({said}): {standing:?}"
        );
    }
    // A finding of beta, named under alpha: unknown there, and not decided.
    assert_eq!(
        decide(
            alice.principal.clone(),
            alice.workspace.clone(),
            alpha.asset.clone(),
            "f-beta",
            "decide-alpha-0002"
        )
        .await?,
        Err(Refused::Unknown)
    );
    assert_eq!(snapshot(&scratch).await?, before, "nothing moved");
    scratch.drop().await
}

/// A scan admitted under one authority is not revived when the owner
/// deselects the repository and selects it again: the new authority has the
/// same epoch but is not the one the scan was admitted under, so its next
/// step is fenced and it publishes nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn deselect_then_reselect_does_not_revive_a_scan() -> Outcome {
    let mut scratch = Scratch::new().await?;
    let store = writer(&mut scratch, PATIENT).await?;
    let first = ready(&store, &scratch, 2710).await?;
    let (p, w) = (&first.owner.principal, &first.owner.workspace);
    let grant = async || -> Result<(String, u64), Failure> {
        store
            .authority(Some((p, w)), w, &first.asset)
            .await
            .map_err(fail)?
            .map_err(fail)?
            .map(|found| (found.grant.authority_id, found.grant.epoch))
            .ok_or_else(|| "an authority".into())
    };
    let (admitted, epoch) = grant().await?;
    store
        .deselect(p, w, &first.asset, CORRELATION)
        .await
        .map_err(fail)?
        .map_err(fail)?;
    let again = store
        .select(p, w, &first.asset, CORRELATION)
        .await
        .map_err(fail)?
        .map_err(fail)?;
    assert_ne!(again, admitted, "a new authority");
    assert_eq!(grant().await?, (again, epoch), "at the same epoch");
    let (_, reserved, _) = store
        .reserve_blob(
            &first.scan,
            &first.lease,
            60,
            BLOB,
            1024,
            reading,
            CORRELATION,
        )
        .await
        .map_err(fail)?
        .map_err(fail)?;
    assert_eq!(reserved, Verdict::Stop(Ending::Fenced, "authority_changed"));
    assert_eq!(
        scan_state(&scratch, &first.scan).await?,
        ("fenced".to_owned(), "authority_changed".to_owned(), 0)
    );
    assert!(
        !matches!(publish(&store, &first, publishing).await, Ok(Verdict::Go)),
        "the old lease publishes nothing"
    );
    assert_eq!(
        scan_state(&scratch, &first.scan).await?,
        ("fenced".to_owned(), "authority_changed".to_owned(), 0)
    );
    scratch.drop().await
}

/// A connection whose proof is older than a day: a repository is not
/// selected on it (refused and audited), and a scan in flight under it is
/// fenced at its next step and publishes nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_stale_proof_refuses_selection_and_fences_a_scan() -> Outcome {
    let mut scratch = Scratch::new().await?;
    let store = writer(&mut scratch, PATIENT).await?;
    let first = ready(&store, &scratch, 2720).await?;
    let (p, w) = (&first.owner.principal, &first.owner.workspace);
    let mut owner = scratch.owner().await?;
    // Aged as a day and an hour passing would: proof_verified_at <= issued_at < expires_at still holds.
    sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
        "UPDATE nv_asset_connections SET verified_at = now() - interval '25 hours' WHERE connection_id = '{connection}';
         UPDATE nv_asset_grants SET proof_verified_at = now() - interval '25 hours', issued_at = now() - interval '25 hours'
          WHERE workspace_id = '{w}' AND state = 'verified';",
        connection = first.connection
    )))
    .execute(&mut owner)
    .await?;
    let other = store
        .overview(p, w)
        .await
        .map_err(fail)?
        .map_err(fail)?
        .repositories
        .iter()
        .find(|one| one.full_name == "octo-2720/repo-102")
        .ok_or("the other repository")?
        .asset_id
        .clone();
    assert_eq!(
        store.select(p, w, &other, CORRELATION).await,
        Ok(Err(Refused::ProofStale))
    );
    let denied: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM nv_asset_audit
          WHERE stage = 'select' AND decision = 'deny' AND reason = 'proof_stale' AND asset_id = $1::uuid",
    )
    .bind(&other)
    .fetch_one(&mut owner)
    .await?;
    owner.close().await?;
    assert_eq!(denied, 1, "the refusal is audited");
    let (_, reserved, _) = store
        .reserve_blob(
            &first.scan,
            &first.lease,
            60,
            BLOB,
            1024,
            reading,
            CORRELATION,
        )
        .await
        .map_err(fail)?
        .map_err(fail)?;
    assert_eq!(reserved, Verdict::Stop(Ending::Fenced, "proof_stale"));
    assert!(
        !matches!(publish(&store, &first, publishing).await, Ok(Verdict::Go)),
        "nothing is published"
    );
    assert_eq!(
        scan_state(&scratch, &first.scan).await?,
        ("fenced".to_owned(), "proof_stale".to_owned(), 0)
    );
    scratch.drop().await
}

/// Row security on every table that has it, behind the store's own filters:
/// with no principal, or another workspace's, the writer's role reads none of
/// a workspace's rows; with the owner's it reads some in each; and it writes
/// no row into a workspace whose member it is not.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn row_security_keeps_workspaces_apart_behind_the_filters() -> Outcome {
    let mut scratch = Scratch::new().await?;
    let store = writer(&mut scratch, PATIENT).await?;
    let address = scratch.role(&ASSET_WRITES).await?;
    // Alice holds a row in each: a flow begun, a connection with its proof,
    // repositories and grant, a scan with a file read, a finding and its
    // decision, a consent, the audit; and, as a worker's lookups leave them,
    // an inventory, a component, a cached answer, a lookup and an advisory.
    let alpha = ready(&store, &scratch, 2730).await?;
    assert_eq!(
        read_and_publish(&store, &alpha, "f-rls").await?,
        Verdict::Go
    );
    let (alice, asset) = (&alpha.owner, alpha.asset.as_str());
    let (issuer, digest, binding) = (issuer_id(APP), "c".repeat(64), "b".repeat(64));
    store
        .start_flow(
            &alice.principal,
            &alice.workspace,
            &nv_authority_pg::assets::FlowStart {
                digest: &digest,
                flow: "install",
                issuer: &issuer,
                binding: &binding,
                installation_id: None,
                verifier: None,
            },
            600,
        )
        .await
        .map_err(fail)?
        .map_err(fail)?;
    store
        .decide_finding(
            &alice.principal,
            &alice.workspace,
            Decide {
                asset_id: asset,
                finding_id: "f-rls",
                disposition: "false_positive",
                reason: "x",
                expires_at: None,
                idempotency_key: "decide-rls-0001",
            },
            CORRELATION,
        )
        .await
        .map_err(fail)?
        .map_err(fail)?;
    store
        .consent_dependencies(
            &alice.principal,
            &alice.workspace,
            asset,
            (vec!["osv".to_owned()], false),
            CORRELATION,
        )
        .await
        .map_err(fail)?
        .map_err(fail)?;
    let mut owner = scratch.owner().await?;
    let bob = account(&mut owner).await?;
    sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
        "INSERT INTO nv_code_scan_inventories(scan_id, workspace_id, attempt, listed, kept)
         SELECT scan_id, workspace_id, 1, 1, 1 FROM nv_code_scans WHERE scan_id = '{scan}';
         INSERT INTO nv_code_scan_components(scan_id, workspace_id, attempt, ordinal, ecosystem, name, version, purl, source, direct, dev, path)
         SELECT scan_id, workspace_id, 1, 0, 'npm', 'lodash', '4.17.20', NULL, 'lock', true, false, 'package-lock.json'
           FROM nv_code_scans WHERE scan_id = '{scan}';
         INSERT INTO nv_code_scan_manifests(scan_id, workspace_id, attempt, path, blob_sha, names, versions)
         SELECT scan_id, workspace_id, 1, 'a.js', repeat('a', 40), ARRAY['npm/lodash'], ARRAY['npm/lodash@4.17.20']
           FROM nv_code_scans WHERE scan_id = '{scan}';
         INSERT INTO nv_dependency_lookup_cache(workspace_id, source, request_key, fetched_at, expires_at, http_status, body, body_sha256)
         SELECT workspace_id, 'osv', repeat('a', 64), now(), now() + interval '6 hours', 200, '{{}}', repeat('e', 64)
           FROM nv_code_scans WHERE scan_id = '{scan}';
         INSERT INTO nv_code_scan_lookups(lookup_id, scan_id, workspace_id, kind, source, request_key, subjects, status, from_cache,
                                          fetched_at, http_status, body_sha256, incomplete, asked_at)
         SELECT gen_random_uuid(), scan_id, workspace_id, 'osv_query', 'osv', repeat('a', 64), ARRAY['npm/lodash@4.17.20'], 'checked',
                false, now(), 200, repeat('e', 64), ARRAY[]::text[], now()
           FROM nv_code_scans WHERE scan_id = '{scan}';
         INSERT INTO nv_code_scan_finding_advisories(scan_id, workspace_id, finding_id, advisory_id, cve)
         SELECT scan_id, workspace_id, 'f-rls', 'GHSA-35jh-r3h4-6jhm', NULL FROM nv_code_scans WHERE scan_id = '{scan}';
         INSERT INTO nv_asset_sites(asset_id, workspace_id, kind, target, state, verified_method, proven_at, verified_at, verified_until, epoch, registered_by)
         SELECT '{site}', workspace_id, 'domain', 'rls.example.com', 'verified', 'dns_txt', now(), now(), now() + interval '7 days', 2, '{principal}'
           FROM nv_code_scans WHERE scan_id = '{scan}';
         INSERT INTO nv_asset_site_challenges(challenge_id, workspace_id, asset_id, target, method, purpose, token_digest, issued_by,
                                              expires_at, consumed_at, outcome)
         SELECT gen_random_uuid(), workspace_id, '{site}', 'rls.example.com', 'dns_txt', 'control', repeat('b', 64), '{principal}',
                now() + interval '1 hour', now(), 'verified'
           FROM nv_code_scans WHERE scan_id = '{scan}';
         INSERT INTO nv_asset_site_policies(policy_id, workspace_id, asset_id, classes, interval_seconds, daily_budget, approved_by, expires_at)
         SELECT '{policy}', workspace_id, '{site}', ARRAY['tls_certificate'], 3600, 1, '{principal}', now() + interval '1 day'
           FROM nv_code_scans WHERE scan_id = '{scan}';
         INSERT INTO nv_asset_site_observations(observation_id, workspace_id, asset_id, policy_id, class, epoch, ticket_digest, state,
                                                observed_at, result)
         SELECT gen_random_uuid(), workspace_id, '{site}', '{policy}', 'tls_certificate', 2, repeat('c', 64), 'recorded', now(), '{{}}'
           FROM nv_code_scans WHERE scan_id = '{scan}';
         INSERT INTO nv_asset_site_suspensions(workspace_id, target, reason)
         SELECT workspace_id, 'rls.example.com', 'a report of abuse' FROM nv_code_scans WHERE scan_id = '{scan}';
         INSERT INTO nv_asset_watches(watch_id, workspace_id, asset_id, approved_by, on_push, expires_at)
         SELECT '{watch}', workspace_id, asset_id, requested_by, true, now() + interval '90 days' FROM nv_code_scans WHERE scan_id = '{scan}';
         INSERT INTO nv_asset_events(event_id, version, workspace_id, asset_id, watch_id, authority_id, authority_epoch, issuer_id, source, kind, branch, state)
         SELECT '{watch}', 1, workspace_id, asset_id, '{watch}', authority_id, 1, '{issuer}', 'look', 'branch_moved', 'main', 'pending'
           FROM nv_code_scans WHERE scan_id = '{scan}';
         INSERT INTO nv_advisories(advisory_id, revision, modified, summary, aliases, record, taken_seq)
         VALUES ('GHSA-35jh-r3h4-6jhm', repeat('d', 64), now(), '', ARRAY[]::text[], '{{}}', 1);
         INSERT INTO nv_workspace_advisories(workspace_id, advisory_id, revision, modified, told_seq, known_since, since)
         SELECT workspace_id, 'GHSA-35jh-r3h4-6jhm', repeat('d', 64), now(), 1, now(), now() FROM nv_code_scans WHERE scan_id = '{scan}';
         INSERT INTO nv_workspace_advisory_texts(workspace_id, advisory_id, until, revision, modified, summary, aliases)
         SELECT workspace_id, 'GHSA-35jh-r3h4-6jhm', now(), repeat('e', 64), now(), '', '{{}}' FROM nv_code_scans WHERE scan_id = '{scan}';
         INSERT INTO nv_asset_advisory_judgements(asset_id, workspace_id, scan_id, seq, as_of, whole, components, found, kept)
         SELECT asset_id, workspace_id, scan_id, 1, now(), true, 1, 1, 1 FROM nv_code_scans WHERE scan_id = '{scan}';
         INSERT INTO nv_asset_advisories(judgement_id, workspace_id, asset_id, advisory_id, revision, ecosystem, name, version, source,
                                         direct, dev, path, state, brought, scan_id)
         SELECT gen_random_uuid(), workspace_id, asset_id, 'GHSA-35jh-r3h4-6jhm', repeat('d', 64), 'npm', 'lodash', '4.17.20', 'lock',
                true, false, 'package-lock.json', 'affected', 'inventory', scan_id
           FROM nv_code_scans WHERE scan_id = '{scan}';
         INSERT INTO nv_assurance_records(record_id, workspace_id, asset_id, digest, name, revision, policy_id, policy_version, observed_at, submitted_by, document)
         SELECT '{claimed}', workspace_id, asset_id, repeat('a', 64), 'Synthetic', commit_sha, 'gate', 1, now(), '{principal}', '{{}}'
           FROM nv_code_scans WHERE scan_id = '{scan}';
         INSERT INTO nv_assurance_components(record_id, workspace_id, asset_id, layer, kind, name, version, found_in)
         SELECT '{claimed}', workspace_id, asset_id, 'installed', 'npm', 'node', '26.15.1', 'synthetic' FROM nv_code_scans WHERE scan_id = '{scan}';
         INSERT INTO nv_assurance_claims(claim_id, workspace_id, asset_id, key, title, scope, outcome, record_id, revision, engine, observed_at, fresh_until)
         SELECT '{claimed}', workspace_id, asset_id, 'tests', 'Synthetic', 'All.', 'pass', '{claimed}', commit_sha, 'node', now(), now() + interval '1 day'
           FROM nv_code_scans WHERE scan_id = '{scan}';
         INSERT INTO nv_assurance_needs(claim_id, workspace_id, record_id, layer, kind, name)
         SELECT '{claimed}', workspace_id, '{claimed}', 'installed', 'npm', 'node' FROM nv_code_scans WHERE scan_id = '{scan}';
         INSERT INTO nv_assurance_signatures(record_id, key_id, workspace_id, asset_id, signer, sig, received_at)
         SELECT '{claimed}', repeat('a', 64), workspace_id, asset_id, 'Synthetic', 'c2ln', now() FROM nv_code_scans WHERE scan_id = '{scan}';
         INSERT INTO nv_assurance_signature_standings(record_id, key_id, workspace_id, standing, since)
         SELECT '{claimed}', repeat('a', 64), workspace_id, 'trusted', now() FROM nv_code_scans WHERE scan_id = '{scan}';
         INSERT INTO nv_assurance_doubts(workspace_id, advisory_id, claim_id, asset_id)
         SELECT workspace_id, 'GHSA-35jh-r3h4-6jhm', '{claimed}', asset_id FROM nv_code_scans WHERE scan_id = '{scan}';
         INSERT INTO nv_assurance_standings(claim_id, workspace_id, asset_id, state, because, seq, since)
         SELECT '{claimed}', workspace_id, asset_id, 'current', '[]', 1, now() FROM nv_code_scans WHERE scan_id = '{scan}';
         INSERT INTO nv_assurance_changes(claim_id, seq, workspace_id, asset_id, state, because)
         SELECT '{claimed}', 1, workspace_id, asset_id, 'current', '[]' FROM nv_code_scans WHERE scan_id = '{scan}';
         INSERT INTO nv_assurance_reviews(asset_id, workspace_id, facts, judged, reviewed_at)
         SELECT asset_id, workspace_id, 'synthetic', '', now() FROM nv_code_scans WHERE scan_id = '{scan}';
         INSERT INTO nv_assurance_revocations(workspace_id, policy_id, policy_version, reason, revoked_by)
         SELECT workspace_id, 'gate', 2, 'synthetic', '{principal}' FROM nv_code_scans WHERE scan_id = '{scan}';",
        scan = alpha.scan,
        claimed = "5e5e5e5e-0000-4000-8000-000000000058",
        principal = alice.principal,
        site = "5e5e5e5e-0000-4000-8000-000000000048",
        policy = "5e5e5e5e-0000-4000-8000-000000000049",
        watch = "5e5e5e5e-0000-4000-8000-000000000056",
    )))
    .execute(&mut owner)
    .await?;
    let tables: Vec<String> = sqlx::query_scalar(
        // The feed's own tables, and whom the operator trusts, are of no workspace, and no owner reads them at all: assurance.rs and
        // provenance.rs have tests of their own for them.
        "SELECT relname::text FROM pg_class
          WHERE relrowsecurity AND relkind = 'r' AND relnamespace = 'public'::regnamespace AND relname NOT LIKE 'nv\\_advisor%'
            AND relname NOT LIKE 'nv\\_provenance%' ORDER BY relname",
    )
    .fetch_all(&mut owner)
    .await?;
    owner.close().await?;
    assert!(
        tables.len() >= 38,
        "every table with row security: {tables:?}"
    );

    let mut writer_connection = PgConnection::connect(&address).await?;
    // Alice's rows in each table, as the writer's role reads them under a setting.
    let mut seen = async |setting: Option<(&str, &str)>| -> Result<Vec<(String, i64)>, Failure> {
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
        let mut rows = Vec::new();
        for table in &tables {
            let count: i64 = sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
                "SELECT count(*) FROM {table} WHERE workspace_id = $1::uuid"
            )))
            .bind(&alice.workspace)
            .fetch_one(&mut writer_connection)
            .await?;
            rows.push((table.clone(), count));
        }
        sqlx::raw_sql("COMMIT")
            .execute(&mut writer_connection)
            .await?;
        Ok(rows)
    };
    let none = |rows: &[(String, i64)]| rows.iter().all(|(_, count)| *count == 0);
    let each = |rows: &[(String, i64)]| rows.iter().all(|(_, count)| *count > 0);
    let anonymous = seen(None).await?;
    assert!(none(&anonymous), "no principal, no rows: {anonymous:?}");
    let stranger = seen(Some(("nv.request_principal", &bob.principal))).await?;
    assert!(none(&stranger), "another tenant's principal: {stranger:?}");
    let own = seen(Some(("nv.request_principal", &alice.principal))).await?;
    assert!(each(&own), "the owner reads each table's rows: {own:?}");
    // System work reads every asset table; the account tables (036) are a member's own alone.
    let system = seen(Some(("nv.asset_scope", "system"))).await?;
    let (accounts, assets): (Vec<_>, Vec<_>) = system
        .into_iter()
        .partition(|(table, _)| table.starts_with("nv_account_"));
    assert!(none(&accounts) && accounts.len() == 2, "{accounts:?}");
    assert!(
        each(&assets),
        "system work reads the asset tables: {assets:?}"
    );

    // A row written into Alice's workspace under Bob's principal is refused
    // by the policy itself, and none of hers there is changed or removed.
    let mut as_bob = async |statement: String| -> Result<Result<u64, String>, Failure> {
        sqlx::raw_sql("BEGIN")
            .execute(&mut writer_connection)
            .await?;
        sqlx::query("SELECT set_config('nv.request_principal', $1, true)")
            .bind(&bob.principal)
            .execute(&mut writer_connection)
            .await?;
        let ended = sqlx::query(sqlx::AssertSqlSafe(statement))
            .execute(&mut writer_connection)
            .await;
        sqlx::raw_sql("ROLLBACK")
            .execute(&mut writer_connection)
            .await?;
        Ok(match ended {
            Ok(done) => Ok(done.rows_affected()),
            Err(error) => Err(error
                .as_database_error()
                .and_then(|db| db.code().map(std::borrow::Cow::into_owned))
                .unwrap_or_else(|| error.to_string())),
        })
    };
    let (scan, hers, his) = (&alpha.scan, &alice.workspace, &bob.principal);
    let site = "5e5e5e5e-0000-4000-8000-000000000048";
    let policy = "5e5e5e5e-0000-4000-8000-000000000049";
    let claimed = "5e5e5e5e-0000-4000-8000-000000000058";
    for forged in [
        format!(
            "INSERT INTO nv_code_scan_findings(scan_id, workspace_id, finding_id, asset_id, commit_sha, engine_version, ruleset,
                                               rule_id, category, severity, verdict, title, why, fix)
             VALUES ('{scan}', '{hers}', 'f-forged', '{asset}', '{COMMIT}', '3.0.0', 'uranus-3.0.0', 'SEC-011', 'injection', 'critical',
                     'confirmed', 't', '', '')"
        ),
        format!(
            "INSERT INTO nv_code_scan_manifests(scan_id, workspace_id, attempt, path, blob_sha, names, versions)
             VALUES ('{scan}', '{hers}', 2, 'a.js', repeat('a', 40), ARRAY['npm/evil'], ARRAY['npm/evil@1.0.0'])"
        ),
        format!(
            "INSERT INTO nv_dependency_lookup_cache(workspace_id, source, request_key, fetched_at, expires_at, http_status, body, body_sha256)
             VALUES ('{hers}', 'osv', repeat('f', 64), now(), now() + interval '6 hours', 200, '{{}}', repeat('e', 64))"
        ),
        format!(
            "INSERT INTO nv_asset_dependency_consents(consent_id, workspace_id, asset_id, sources, registry, decided_by, decided_at)
             VALUES (gen_random_uuid(), '{hers}', '{asset}', '{{osv}}', true, '{his}', now())"
        ),
        format!(
            "INSERT INTO nv_asset_sites(asset_id, workspace_id, kind, target, state, epoch, registered_by)
             VALUES (gen_random_uuid(), '{hers}', 'domain', 'forged.example.com', 'registered', 1, '{his}')"
        ),
        format!(
            "INSERT INTO nv_asset_site_challenges(challenge_id, workspace_id, asset_id, target, method, purpose, token_digest, issued_by, expires_at)
             VALUES (gen_random_uuid(), '{hers}', '{site}', 'rls.example.com', 'dns_txt', 'control', repeat('d', 64), '{his}', now() + interval '1 hour')"
        ),
        format!(
            "INSERT INTO nv_asset_site_policies(policy_id, workspace_id, asset_id, classes, interval_seconds, daily_budget, approved_by, expires_at)
             VALUES (gen_random_uuid(), '{hers}', '{site}', ARRAY['tls_certificate'], 3600, 1, '{his}', now() + interval '1 day')"
        ),
        format!(
            "INSERT INTO nv_asset_site_observations(observation_id, workspace_id, asset_id, policy_id, class, epoch, ticket_digest, state, observed_at, result)
             VALUES (gen_random_uuid(), '{hers}', '{site}', '{policy}', 'tls_certificate', 2, repeat('d', 64), 'recorded', now(), '{{}}')"
        ),
        format!(
            "INSERT INTO nv_asset_watches(watch_id, workspace_id, asset_id, approved_by, on_push, expires_at)
             VALUES (gen_random_uuid(), '{hers}', '{asset}', '{his}', true, now() + interval '1 day')"
        ),
        format!(
            "INSERT INTO nv_asset_events(event_id, version, workspace_id, asset_id, watch_id, authority_id, authority_epoch, issuer_id, source, kind, branch, state)
             VALUES (gen_random_uuid(), 1, '{hers}', '{asset}', '5e5e5e5e-0000-4000-8000-000000000056', gen_random_uuid(), 1, '{issuer}', 'look',
                     'branch_moved', 'main', 'pending')"
        ),
        format!(
            "INSERT INTO nv_assurance_records(record_id, workspace_id, asset_id, digest, name, revision, policy_id, policy_version, observed_at, submitted_by, document)
             VALUES (gen_random_uuid(), '{hers}', '{asset}', repeat('f', 64), 'Forged', '{COMMIT}', 'gate', 1, now(), '{his}', '{{}}')"
        ),
        format!(
            "INSERT INTO nv_assurance_components(record_id, workspace_id, asset_id, layer, kind, name, version, found_in)
             VALUES ('{claimed}', '{hers}', '{asset}', 'deployed', 'npm', 'node', '26.15.1', 'forged')"
        ),
        format!(
            "INSERT INTO nv_assurance_claims(claim_id, workspace_id, asset_id, key, title, scope, outcome, record_id, revision, engine, observed_at, fresh_until)
             VALUES (gen_random_uuid(), '{hers}', '{asset}', 'forged', 'Forged', 'All.', 'pass', '{claimed}', '{COMMIT}', 'node', now(), now() + interval '1 day')"
        ),
        format!(
            "INSERT INTO nv_assurance_needs(claim_id, workspace_id, record_id, layer, kind, name)
             VALUES ('{claimed}', '{hers}', '{claimed}', 'installed', 'npm', 'node')"
        ),
        format!(
            "INSERT INTO nv_assurance_signatures(record_id, key_id, workspace_id, asset_id, signer, sig, received_at)
             VALUES ('{claimed}', repeat('f', 64), '{hers}', '{asset}', 'Forged', 'c2ln', now())"
        ),
        format!(
            "INSERT INTO nv_assurance_signature_standings(record_id, key_id, workspace_id, standing, since)
             VALUES ('{claimed}', repeat('f', 64), '{hers}', 'trusted', now())"
        ),
        // Whom the operator trusts is no owner's to say, whatever the workspace.
        "INSERT INTO nv_provenance_signers(key_id, name, key, repositories, valid_from, valid_until)
         SELECT encode(sha256(k), 'hex'), 'Forged', k, ARRAY[1], now(), now() + interval '1 day' FROM decode(repeat('00', 44), 'hex') AS k"
            .to_owned(),
        format!(
            "INSERT INTO nv_assurance_standings(claim_id, workspace_id, asset_id, state, because, seq, since)
             VALUES ('{claimed}', '{hers}', '{asset}', 'current', '[]', 9, now())"
        ),
        format!(
            "INSERT INTO nv_assurance_changes(claim_id, seq, workspace_id, asset_id, state, because)
             VALUES ('{claimed}', 9, '{hers}', '{asset}', 'current', '[]')"
        ),
        format!(
            "INSERT INTO nv_assurance_reviews(asset_id, workspace_id, facts, judged, reviewed_at) VALUES ('{asset}', '{hers}', 'forged', '', now())"
        ),
        format!(
            "INSERT INTO nv_assurance_revocations(workspace_id, policy_id, policy_version, reason, revoked_by) VALUES ('{hers}', 'gate', 1, 'forged', '{his}')"
        ),
        // An operator's stop is the tables' owner's to write: the plane's role may not, in any workspace.
        format!(
            "INSERT INTO nv_asset_site_suspensions(workspace_id, target, reason) VALUES ('{hers}', 'forged.example.com', 'x')"
        ),
        "INSERT INTO nv_asset_site_suspensions(reason) VALUES ('x')".to_owned(),
    ] {
        assert_eq!(
            as_bob(forged.clone()).await?,
            Err("42501".to_owned()),
            "row-level security refuses it: {forged}"
        );
    }
    for untouched in [
        format!("UPDATE nv_asset_sites SET state = 'removed' WHERE workspace_id = '{hers}'"),
        format!(
            "UPDATE nv_asset_site_policies SET revoked_at = now() WHERE workspace_id = '{hers}'"
        ),
        format!(
            "UPDATE nv_code_scan_lookups SET status = 'unavailable' WHERE workspace_id = '{hers}'"
        ),
        format!(
            "UPDATE nv_asset_watches SET ended_at = now(), ended_reason = 'owner' WHERE workspace_id = '{hers}'"
        ),
        format!(
            "UPDATE nv_assurance_signature_standings SET since = now() WHERE workspace_id = '{hers}'"
        ),
        "DELETE FROM nv_provenance_signers".to_owned(),
        format!("UPDATE nv_assurance_standings SET state = 'stale' WHERE workspace_id = '{hers}'"),
        format!("UPDATE nv_assurance_reviews SET facts = 'x' WHERE workspace_id = '{hers}'"),
        format!("DELETE FROM nv_asset_events WHERE workspace_id = '{hers}'"),
        format!("DELETE FROM nv_code_scan_files WHERE workspace_id = '{hers}'"),
        format!("DELETE FROM nv_asset_site_observations WHERE workspace_id = '{hers}'"),
        format!("DELETE FROM nv_code_scan_manifests WHERE workspace_id = '{hers}'"),
        format!("DELETE FROM nv_dependency_lookup_cache WHERE workspace_id = '{hers}'"),
    ] {
        assert_eq!(as_bob(untouched.clone()).await?, Ok(0), "{untouched}");
    }
    writer_connection.close().await?;
    scratch.drop().await
}

/// Each charge's ending, and how often each scan's stranded charges are in
/// the audit (the first scan's first).
async fn stranded_states(
    owner: &mut PgConnection,
    ids: [&str; 3],
    first: &str,
) -> Result<(Vec<(String, Option<bool>, Option<i32>)>, Vec<(String, i64)>), Failure> {
    let found = sqlx::query_as(
        "SELECT status, from_cache, http_status FROM nv_code_scan_lookups
          WHERE lookup_id = ANY($1::uuid[]) ORDER BY array_position($1::uuid[], lookup_id)",
    )
    .bind(ids)
    .fetch_all(&mut *owner)
    .await?;
    let audited = sqlx::query_as(
        "SELECT job_id::text, count(*) FROM nv_asset_audit
          WHERE reason = 'lookup_stranded' AND stage = 'scan' AND decision = 'record' AND scan_stage IS NOT NULL
          GROUP BY job_id ORDER BY job_id::text = $1 DESC",
    )
    .bind(first)
    .fetch_all(&mut *owner)
    .await?;
    Ok((found, audited))
}

/// A charge left `asking` (the plane stopped, its runtime went, its record
/// failed) is ended `unavailable`, not from the cache, once it is older than
/// any request can run (046): at a publication and at an ending, of that
/// scan only, and at any claim, of every scan; each scan that had one is in
/// the audit. A younger charge is left; a record that comes after is refused
/// and the first ending stands. Each charge names the attempt that asked it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_charge_left_asking_is_ended_unavailable_once_no_request_can_answer_it() -> Outcome {
    use nv_authority_pg::lookups::{Answer, Asked, STRANDED_SECONDS};
    let mut scratch = Scratch::new().await?;
    let store = writer(&mut scratch, PATIENT).await?;
    let first = ready(&store, &scratch, 2900).await?;
    let second = ready(&store, &scratch, 2901).await?;
    let mut owner = scratch.owner().await?;
    sqlx::query(
        "INSERT INTO nv_asset_dependency_consents(consent_id, workspace_id, asset_id, sources, registry, decided_by, decided_at)
         SELECT gen_random_uuid(), workspace_id, asset_id, '{osv}', false, requested_by, clock_timestamp()
           FROM nv_code_scans WHERE scan_id = ANY($1::uuid[])",
    )
    .bind([&first.scan, &second.scan])
    .execute(&mut owner)
    .await?;
    // The second scan's first attempt lapses; its second attempt asks.
    sqlx::query(LAPSED_PAST_BACKOFF)
        .bind(&second.scan)
        .execute(&mut owner)
        .await?;
    let again = "lease-stranded-again-0123456789abcdef01234".to_owned();
    let claimed = store
        .claim_scan("race-again", &again, 60, RULESET, CORRELATION)
        .await
        .map_err(fail)?
        .ok_or("the scan claimed again")?;
    assert_eq!(claimed.scan_id, second.scan);
    let ask = |scan: &str, lease: &str| {
        let (store, scan, lease) = (store.clone(), scan.to_owned(), lease.to_owned());
        async move {
            match store
                .ask_lookup(
                    &scan,
                    &lease,
                    60,
                    question("osv_query", 9),
                    reading,
                    CORRELATION,
                )
                .await
                .map_err(fail)?
            {
                Ok(Asked::Charged(lookup, _)) => Ok::<String, Failure>(lookup),
                other => Err(format!("charged: {other:?}").into()),
            }
        }
    };
    let (old, young) = (
        ask(&first.scan, &first.lease).await?,
        ask(&first.scan, &first.lease).await?,
    );
    let other = ask(&second.scan, &again).await?;
    let attempts: Vec<Option<i32>> = sqlx::query_scalar(
        "SELECT attempt FROM nv_code_scan_lookups WHERE lookup_id = ANY($1::uuid[]) ORDER BY array_position($1::uuid[], lookup_id)",
    )
    .bind([&old, &young, &other])
    .fetch_all(&mut owner)
    .await?;
    assert_eq!(
        attempts,
        [Some(1), Some(1), Some(2)],
        "each charge names the attempt that asked it"
    );
    let age = format!(
        "UPDATE nv_code_scan_lookups SET asked_at = clock_timestamp() - make_interval(secs => {})
          WHERE lookup_id = ANY($1::uuid[])",
        STRANDED_SECONDS + 1
    );
    sqlx::query(sqlx::AssertSqlSafe(age.clone()))
        .bind([&old, &other])
        .execute(&mut owner)
        .await?;
    let ids = [old.as_str(), young.as_str(), other.as_str()];
    let asking = ("asking".to_owned(), None, None);
    let stranded = ("unavailable".to_owned(), Some(false), None);
    // A publication ends its own scan's stranded charge, not a younger one,
    // nor another scan's.
    assert_eq!(publish(&store, &first, publishing).await?, Verdict::Go);
    assert_eq!(
        stranded_states(&mut owner, ids, &first.scan).await?,
        (
            vec![stranded.clone(), asking.clone(), asking.clone()],
            vec![(first.scan.clone(), 1)]
        )
    );
    // The record that comes after is refused; the first ending stands.
    let late = Answer {
        status: "checked",
        from_cache: false,
        http_status: Some(200),
        body: None,
        body_sha256: None,
        fetched_at: None,
        ttl_seconds: 60,
        incomplete: Vec::new(),
        answered: Vec::new(),
    };
    assert_eq!(
        store
            .record_lookup(&old, late, CORRELATION)
            .await
            .map_err(fail)?,
        Err(Refused::Unknown)
    );
    // An ending ends its own scan's.
    store
        .end_scan(
            &second.scan,
            &again,
            Ending::Failed,
            "engine_error",
            CORRELATION,
        )
        .await
        .map_err(fail)?
        .map_err(fail)?;
    assert_eq!(
        stranded_states(&mut owner, ids, &first.scan).await?,
        (
            vec![stranded.clone(), asking.clone(), stranded.clone()],
            vec![(first.scan.clone(), 1), (second.scan.clone(), 1)]
        )
    );
    // A claim ends any scan's, one that finished long ago too.
    sqlx::query(sqlx::AssertSqlSafe(age))
        .bind([&young])
        .execute(&mut owner)
        .await?;
    let none = store
        .claim_scan(
            "race-idle",
            "lease-stranded-idle-0123456789abcdef0123",
            60,
            RULESET,
            CORRELATION,
        )
        .await
        .map_err(fail)?;
    assert!(none.is_none(), "nothing left to claim");
    assert_eq!(
        stranded_states(&mut owner, ids, &first.scan).await?,
        (
            vec![stranded.clone(), stranded.clone(), stranded],
            vec![(first.scan.clone(), 2), (second.scan.clone(), 1)]
        )
    );
    owner.close().await?;
    scratch.drop().await
}

const GHSA: &str = "GHSA-35jh-r3h4-6jhm";
const CVE: &str = "CVE-2021-23337";
const LODASH: &str = "npm/lodash@4.17.20";
/// OSV's batch answer for lodash 4.17.20 alone.
const NAMED: &str = r#"{"results":[{"vulns":[{"id":"GHSA-35jh-r3h4-6jhm"}]}]}"#;

/// The owner's consent to OSV for the asset, given or withdrawn as the page does it.
async fn decide(store: &AssetStore, ready: &Ready, sources: &[&str]) -> Outcome {
    store
        .consent_dependencies(
            &ready.owner.principal,
            &ready.owner.workspace,
            &ready.asset,
            (sources.iter().map(|one| (*one).to_owned()).collect(), false),
            CORRELATION,
        )
        .await
        .map_err(fail)?
        .map_err(fail)?;
    Ok(())
}

/// What `a.js`, the scan's one file, states when it is read as a manifest.
fn stating(names: &[&str], versions: &[&str]) -> Vec<nv_authority_pg::lookups::Manifest> {
    let owned = |list: &[&str]| list.iter().map(|one| (*one).to_owned()).collect();
    vec![nv_authority_pg::lookups::Manifest {
        path: "a.js".to_owned(),
        blob_sha: BLOB.to_owned(),
        names: owned(names),
        versions: owned(versions),
    }]
}

/// An OSV query that names `packages` (`ecosystem/name@version`), each as a manifest must state it.
fn naming(packages: &[&str], quota: u32) -> nv_authority_pg::lookups::Question {
    nv_authority_pg::lookups::Question {
        subjects: packages.iter().map(|one| (*one).to_owned()).collect(),
        identities: packages
            .iter()
            .map(|one| {
                let name = one.rsplit_once('@').map_or(*one, |(name, _)| name);
                (name.to_owned(), Some((*one).to_owned()))
            })
            .collect(),
        ..question("osv_query", quota)
    }
}

/// An answer OSV gave, not the cache.
fn osv(body: &str, answered: &[&str]) -> nv_authority_pg::lookups::Answer {
    nv_authority_pg::lookups::Answer {
        status: "checked",
        from_cache: false,
        http_status: Some(200),
        body: Some(body.to_owned()),
        body_sha256: Some("e".repeat(64)),
        fetched_at: None,
        ttl_seconds: 3600,
        incomplete: Vec::new(),
        answered: answered.iter().map(|one| (*one).to_owned()).collect(),
    }
}

/// The scan reads its one file, which states lodash 4.17.20, as the plane keeps it before it answers the worker.
async fn read_manifest(store: &AssetStore, scan: &str, lease: &str) -> Outcome {
    read_blob(store, scan, lease).await?;
    store
        .keep_manifests(scan, lease, stating(&["npm/lodash"], &[LODASH]))
        .await
        .map_err(fail)?
        .map_err(fail)?;
    Ok(())
}

async fn charge(
    store: &AssetStore,
    scan: &str,
    lease: &str,
    question: nv_authority_pg::lookups::Question,
) -> Result<nv_authority_pg::lookups::Asked, Failure> {
    store
        .ask_lookup(scan, lease, 60, question, reading, CORRELATION)
        .await
        .map_err(fail)?
        .map_err(fail)
}

/// The lookup it was charged as, with whether the cache answered it.
fn charged(asked: nv_authority_pg::lookups::Asked) -> Result<(String, bool), Failure> {
    match asked {
        nv_authority_pg::lookups::Asked::Charged(lookup, cached) => Ok((lookup, cached.is_some())),
        other => Err(format!("charged: {other:?}").into()),
    }
}

/// How often the audit of the scan holds each of `reasons`.
async fn audited(scratch: &Scratch, scan: &str, reasons: &[&str]) -> Result<Vec<i64>, Failure> {
    let mut owner = scratch.owner().await?;
    let counts = sqlx::query_scalar(
        "SELECT (SELECT count(*) FROM nv_asset_audit WHERE job_id = $1::uuid AND reason = asked.reason)
           FROM unnest($2::text[]) WITH ORDINALITY AS asked(reason, place) ORDER BY place",
    )
    .bind(scan)
    .bind(reasons)
    .fetch_all(&mut owner)
    .await?;
    owner.close().await?;
    Ok(counts)
}

/// A second attempt of the scan, its first lapsed: its lease.
async fn claimed_again(
    store: &AssetStore,
    scratch: &Scratch,
    scan: &str,
) -> Result<String, Failure> {
    let mut owner = scratch.owner().await?;
    sqlx::query(LAPSED_PAST_BACKOFF)
        .bind(scan)
        .execute(&mut owner)
        .await?;
    owner.close().await?;
    let lease = "lease-provenance-again-0123456789abcdef0123".to_owned();
    let claimed = store
        .claim_scan("race-again", &lease, 60, RULESET, CORRELATION)
        .await
        .map_err(fail)?
        .ok_or("the scan claimed again")?;
    assert_eq!(claimed.scan_id, scan);
    Ok(lease)
}

/// The store discloses a package only if a file it released to the attempt
/// that asks states it (051, ADR-114 §3): the worker's word for it, a file
/// not released, another blob at that path or another attempt's reading
/// count for nothing. What it refuses is charged to no one and is in the
/// audit; a name alone needs only the name. A retry is a new attempt: it
/// reads the manifest again, may read again what the workspace's cache
/// holds though the first attempt spent the scan's quota, and sends nothing
/// more out.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_lookup_names_only_what_a_released_manifest_states() -> Outcome {
    use nv_authority_pg::lookups::{Asked, Recorded};
    let mut scratch = Scratch::new().await?;
    let store = writer(&mut scratch, PATIENT).await?;
    let ready = ready(&store, &scratch, 3100).await?;
    decide(&store, &ready, &["osv"]).await?;
    let (scan, lease) = (ready.scan.as_str(), ready.lease.as_str());
    let keep = async |lease: &str, manifests| {
        store
            .keep_manifests(scan, lease, manifests)
            .await
            .map_err(fail)?
            .map_err(fail)
    };
    let ask = async |lease: &str, packages: &[&str], quota| {
        charge(&store, scan, lease, naming(packages, quota)).await
    };

    let lodash = stating(&["npm/lodash"], &[LODASH]);
    keep(lease, lodash.clone()).await?;
    assert_eq!(
        ask(lease, &[LODASH], 2).await?,
        Asked::Undeclared(vec![0]),
        "a file not released yet states nothing"
    );
    read_blob(&store, scan, lease).await?;
    for one in &lodash {
        let (mut elsewhere, mut another) = (one.clone(), one.clone());
        "b.js".clone_into(&mut elsewhere.path);
        another.blob_sha = "b".repeat(40);
        keep(lease, vec![elsewhere, another]).await?;
    }
    keep("lease-stranger-0123456789abcdef0123456789", lodash.clone()).await?;
    assert_eq!(ask(lease, &[LODASH], 2).await?, Asked::Undeclared(vec![0]));

    keep(lease, lodash.clone()).await?;
    assert_eq!(
        ask(lease, &["npm/evil@1.0.0", LODASH, "npm/lodash@4.17.21"], 2).await?,
        Asked::Undeclared(vec![0, 2]),
        "a package and a version no manifest states, by their places"
    );
    let by_name = |name: &str| nv_authority_pg::lookups::Question {
        source: "registry",
        subjects: vec![name.to_owned()],
        identities: vec![(name.to_owned(), None)],
        ..question("registry", 2)
    };
    let mut owner = scratch.owner().await?;
    let none: i64 = sqlx::query_scalar("SELECT count(*) FROM nv_code_scan_lookups")
        .fetch_one(&mut owner)
        .await?;
    assert_eq!(none, 0, "nothing refused is charged");
    assert_eq!(audited(&scratch, scan, &["lookup_undeclared"]).await?, [3]);
    store
        .consent_dependencies(
            &ready.owner.principal,
            &ready.owner.workspace,
            &ready.asset,
            (vec!["osv".to_owned()], true),
            CORRELATION,
        )
        .await
        .map_err(fail)?
        .map_err(fail)?;
    assert_eq!(
        charge(&store, scan, lease, by_name("npm/evil")).await?,
        Asked::Undeclared(vec![0])
    );
    charged(charge(&store, scan, lease, by_name("npm/lodash")).await?)?;

    // The first attempt spends the scan's quota of two; its answer is cached.
    let (first, cached) = charged(ask(lease, &[LODASH], 2).await?)?;
    assert!(!cached);
    assert_eq!(
        store
            .record_lookup(&first, osv(NAMED, &[GHSA]), CORRELATION)
            .await
            .map_err(fail)?,
        Ok(Recorded::Kept)
    );
    assert!(
        charged(ask(lease, &[LODASH], 2).await?)?.1,
        "from the cache"
    );
    assert_eq!(ask(lease, &[LODASH], 2).await?, Asked::QuotaExhausted);

    let again = claimed_again(&store, &scratch, scan).await?;
    assert_eq!(
        ask(&again, &[LODASH], 2).await?,
        Asked::Undeclared(vec![0]),
        "what the first attempt was given the second was not"
    );
    read_manifest(&store, scan, &again).await?;
    assert!(
        charged(ask(&again, &[LODASH], 2).await?)?.1,
        "the retry reads the cached answer again"
    );
    // An advisory the first attempt's answer named is not the second's to ask about.
    let named_only = nv_authority_pg::lookups::Question {
        subjects: vec![GHSA.to_owned()],
        named_only: true,
        ..question("osv_record", 9)
    };
    assert_eq!(
        charge(&store, scan, &again, named_only).await?,
        Asked::Refused("lookup_unnamed")
    );
    // Another question, not cached, would be the scan's third sent out.
    let uncached = nv_authority_pg::lookups::Question {
        request_key: "b".repeat(64),
        ..naming(&[LODASH], 1)
    };
    assert_eq!(
        charge(&store, scan, &again, uncached).await?,
        Asked::QuotaExhausted
    );
    owner.close().await?;
    scratch.drop().await
}

/// A consent holds from the question to its answer (ADR-114 §2). Withdrawn
/// before, nothing is charged, whatever the cache holds fresh; withdrawn
/// while a question is being charged, the withdrawal waits for that charge
/// and the answer that comes after it is not kept, given to no one and
/// named nowhere: its receipt is (when, its HTTP status and its SHA-256),
/// and the audit says why. An answer that comes after its attempt is over
/// is the same, by another reason.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_answer_after_the_consent_or_the_attempt_is_over_keeps_only_its_receipt() -> Outcome {
    use nv_authority_pg::lookups::{Asked, Recorded};
    let mut scratch = Scratch::new().await?;
    let store = writer(&mut scratch, PATIENT).await?;
    let ready = ready(&store, &scratch, 3110).await?;
    let (scan, lease) = (ready.scan.as_str(), ready.lease.as_str());
    decide(&store, &ready, &["osv"]).await?;
    read_manifest(&store, scan, lease).await?;

    // Withdrawn while the question is held inside its transaction: it waits.
    let (judge, on_reached, release) = held_judge(reading);
    let asking = {
        let (store, scan, lease) = (store.clone(), ready.scan.clone(), ready.lease.clone());
        tokio::spawn(async move {
            store
                .ask_lookup(&scan, &lease, 60, naming(&[LODASH], 9), judge, CORRELATION)
                .await
        })
    };
    arrived(on_reached).await?;
    let withdrawing = {
        let (store, p, w, a) = (
            store.clone(),
            ready.owner.principal.clone(),
            ready.owner.workspace.clone(),
            ready.asset.clone(),
        );
        tokio::spawn(async move {
            store
                .consent_dependencies(&p, &w, &a, (Vec::new(), false), CORRELATION)
                .await
        })
    };
    assert!(
        someone_waits(&scratch).await?,
        "a withdrawal waits for the question being charged"
    );
    release.send(())?;
    let (flying, _) = charged(asking.await?.map_err(fail)?.map_err(fail)?)?;
    withdrawing.await?.map_err(fail)?.map_err(fail)?;
    assert_eq!(
        store
            .record_lookup(&flying, osv(NAMED, &[GHSA]), CORRELATION)
            .await
            .map_err(fail)?,
        Ok(Recorded::Withdrawn)
    );
    assert_eq!(
        charge(&store, scan, lease, naming(&[LODASH], 9)).await?,
        Asked::NotAsked
    );

    // Given again: the answer withheld is not in the cache; a new one is.
    decide(&store, &ready, &["osv"]).await?;
    let (kept, cached) = charged(charge(&store, scan, lease, naming(&[LODASH], 9)).await?)?;
    assert!(!cached, "what was withheld is not cached");
    assert_eq!(
        store
            .record_lookup(&kept, osv(NAMED, &[GHSA]), CORRELATION)
            .await
            .map_err(fail)?,
        Ok(Recorded::Kept)
    );
    decide(&store, &ready, &["deps_dev"]).await?;
    assert_eq!(
        charge(&store, scan, lease, naming(&[LODASH], 9)).await?,
        Asked::NotAsked,
        "a fresh cached answer is not read without the consent"
    );
    decide(&store, &ready, &["osv"]).await?;

    // Its attempt lapses and another begins before the answer comes.
    let other = nv_authority_pg::lookups::Question {
        request_key: "b".repeat(64),
        ..naming(&[LODASH], 9)
    };
    let (late, _) = charged(charge(&store, scan, lease, other).await?)?;
    claimed_again(&store, &scratch, scan).await?;
    assert_eq!(
        store
            .record_lookup(&late, osv(NAMED, &[GHSA]), CORRELATION)
            .await
            .map_err(fail)?,
        Ok(Recorded::Late)
    );

    let mut owner = scratch.owner().await?;
    let receipts: Vec<(String, Option<i32>, bool, bool, i32, bool)> = sqlx::query_as(
        "SELECT status, http_status, body_sha256 IS NOT NULL, fetched_at IS NOT NULL, cardinality(answered), advisories IS NULL
           FROM nv_code_scan_lookups WHERE lookup_id = ANY($1::uuid[]) ORDER BY array_position($1::uuid[], lookup_id)",
    )
    .bind([&flying, &kept, &late])
    .fetch_all(&mut owner)
    .await?;
    let receipt = ("unavailable".to_owned(), Some(200), true, true, 0, true);
    assert_eq!(
        receipts,
        [
            receipt.clone(),
            ("checked".to_owned(), Some(200), true, true, 1, false),
            receipt
        ]
    );
    let keys: Vec<String> =
        sqlx::query_scalar("SELECT request_key FROM nv_dependency_lookup_cache")
            .fetch_all(&mut owner)
            .await?;
    assert_eq!(keys, ["a".repeat(64)], "only the answer that was kept");
    owner.close().await?;
    assert_eq!(
        audited(&scratch, scan, &["lookup_consent_withdrawn", "lookup_late"]).await?,
        [1, 1]
    );
    scratch.drop().await
}

/// Advisories a worker claims: each id, with a CVE or none.
type Claims<'a> = &'a [(&'a str, Option<&'a str>)];

/// A dependency finding on lodash 4.17.20 at `a.js`, claiming `advisories`.
fn dependency(id: &str, advisories: Claims<'_>) -> Finding {
    Finding {
        rule_id: "DEP-003".to_owned(),
        category: "dependencies".to_owned(),
        severity: "serious".to_owned(),
        evidence: serde_json::from_value(serde_json::json!({
            "v": 1, "kind": "fact", "subject": { "package": "lodash", "version": "4.17.20", "ecosystem": "npm" }
        }))
        .ok(),
        advisories: advisories
            .iter()
            .map(|(id, cve)| nv_authority_pg::scans::Advisory {
                id: (*id).to_owned(),
                cve: cve.map(str::to_owned),
                ..nv_authority_pg::scans::Advisory::default()
            })
            .collect(),
        ..finding(id)
    }
}

async fn publish_findings(
    store: &AssetStore,
    ready: &Ready,
    lease: &str,
    findings: Vec<Finding>,
) -> Result<Verdict, Failure> {
    let read_one = serde_json::json!({
        "filesInTree": 1, "eligible": 1, "read": 1, "unreadable": 0, "skipped": {},
        "treeTruncated": false, "complete": true, "limits": []
    });
    store
        .publish_scan(
            &ready.scan,
            lease,
            RULESET,
            findings,
            read_one,
            publishing,
            CORRELATION,
        )
        .await
        .map_err(fail)?
        .map_err(fail)
}

/// The scan's attempt asks OSV of lodash 4.17.20, then for its advisory's
/// record, and is answered both: the ids of the two lookups.
async fn advised(store: &AssetStore, scan: &str, lease: &str) -> Result<(String, String), Failure> {
    let (query, _) = charged(charge(store, scan, lease, naming(&[LODASH], 9)).await?)?;
    store
        .record_lookup(&query, osv(NAMED, &[GHSA]), CORRELATION)
        .await
        .map_err(fail)?
        .map_err(fail)?;
    let record = nv_authority_pg::lookups::Question {
        request_key: "c".repeat(64),
        subjects: vec![GHSA.to_owned()],
        named_only: true,
        ..question("osv_record", 9)
    };
    let (record, _) = charged(charge(store, scan, lease, record).await?)?;
    let body = format!(r#"{{"id":"{GHSA}","aliases":["{CVE}"]}}"#);
    store
        .record_lookup(&record, osv(&body, &[GHSA, CVE]), CORRELATION)
        .await
        .map_err(fail)?
        .map_err(fail)?;
    Ok((query, record))
}

/// A publication that names an advisory, or a CVE of one, that the plane's
/// own answers to this attempt do not name publishes nothing at all: no
/// finding of it, no advisory, a failed scan that says so, and the reason in
/// the audit. So does one that says a version has advisories and names none
/// where the whole answer says it has none.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_contradicted_advisory_prevents_the_publication() -> Outcome {
    let mut scratch = Scratch::new().await?;
    let store = writer(&mut scratch, PATIENT).await?;
    let cases: [(Claims<'_>, &str); 3] = [
        (
            &[(GHSA, None), ("GHSA-fabricated-0000", None)],
            "advisory_unnamed",
        ),
        (&[(GHSA, Some("CVE-2099-0001"))], "advisory_mismatch"),
        (&[], "advisory_unnamed"),
    ];
    for (installation, (claims, reason)) in (3120_u64..).zip(cases) {
        let ready = ready(&store, &scratch, installation).await?;
        decide(&store, &ready, &["osv"]).await?;
        read_manifest(&store, &ready.scan, &ready.lease).await?;
        if claims.is_empty() {
            let (query, _) =
                charged(charge(&store, &ready.scan, &ready.lease, naming(&[LODASH], 9)).await?)?;
            store
                .record_lookup(&query, osv(r#"{"results":[{}]}"#, &[]), CORRELATION)
                .await
                .map_err(fail)?
                .map_err(fail)?;
        } else {
            advised(&store, &ready.scan, &ready.lease).await?;
        }
        // A finding of no advisory beside it goes down with it.
        let findings = vec![finding("f-sound"), dependency("f-claims", claims)];
        assert_eq!(
            publish_findings(&store, &ready, &ready.lease, findings).await?,
            Verdict::Stop(Ending::Failed, "publication_invalid"),
            "{claims:?}"
        );
        assert_eq!(
            scan_state(&scratch, &ready.scan).await?,
            ("failed".to_owned(), "publication_invalid".to_owned(), 0),
            "{claims:?}"
        );
        assert_eq!(
            audited(&scratch, &ready.scan, &[reason, "published"]).await?,
            [1, 0]
        );
        let mut owner = scratch.owner().await?;
        let advisories: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM nv_code_scan_finding_advisories WHERE scan_id = $1::uuid",
        )
        .bind(&ready.scan)
        .fetch_one(&mut owner)
        .await?;
        owner.close().await?;
        assert_eq!(advisories, 0);
        assert!(
            publish_findings(&store, &ready, &ready.lease, Vec::new())
                .await
                .is_err(),
            "the lease that was refused publishes nothing after"
        );
    }
    scratch.drop().await
}

/// What binds a finding's advisory reads the same as written in the scan's
/// own answer and in the findings, each naming the lookups that named it,
/// whose SHA-256 and time the dependencies read gives. The claim a worker makes
/// cannot name a lookup itself. Each other state keeps no advisory as
/// verified: never asked, asked by an earlier attempt only, unanswered, and
/// a CVE whose record was not read.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_verified_binding_survives_the_write_and_every_read() -> Outcome {
    let mut scratch = Scratch::new().await?;
    let store = writer(&mut scratch, PATIENT).await?;
    let ready = ready(&store, &scratch, 3130).await?;
    decide(&store, &ready, &["osv"]).await?;
    read_manifest(&store, &ready.scan, &ready.lease).await?;
    let (query, record) = advised(&store, &ready.scan, &ready.lease).await?;
    let claimed: nv_authority_pg::scans::Advisory =
        serde_json::from_value(serde_json::json!({ "id": GHSA, "cve": CVE }))?;
    let forged = serde_json::from_value::<nv_authority_pg::scans::Advisory>(
        serde_json::json!({ "id": GHSA, "cve": CVE, "queryLookupId": "forged" }),
    );
    assert!(
        forged.map_or(true, |one| one.query_lookup_id.is_none()),
        "a worker's claim names no lookup"
    );
    let mut sound = dependency("f-verified", &[]);
    sound.advisories = vec![claimed];
    assert_eq!(
        publish_findings(&store, &ready, &ready.lease, vec![sound]).await?,
        Verdict::Go
    );
    let expected = serde_json::json!([{ "id": GHSA, "cve": CVE, "queryLookupId": query, "recordLookupId": record }]);
    let (p, w, a) = (&ready.owner.principal, &ready.owner.workspace, &ready.asset);
    let (_, findings, _) = store
        .scan(p, w, &ready.scan)
        .await
        .map_err(fail)?
        .map_err(fail)?;
    let verified = serde_json::json!("verified");
    let one = serde_json::to_value(&findings)?;
    assert_eq!(
        (
            one.pointer("/0/advisoryBinding"),
            one.pointer("/0/advisories")
        ),
        (Some(&verified), Some(&expected)),
        "the scan's answer: {one}"
    );
    let standing = serde_json::to_value(
        store
            .findings(p, w, Some(a))
            .await
            .map_err(fail)?
            .map_err(fail)?,
    )?;
    assert_eq!(
        (
            standing.pointer("/tracked/0/advisoryBinding"),
            standing.pointer("/tracked/0/advisories")
        ),
        (Some(&verified), Some(&expected)),
        "the findings answer: {standing}"
    );
    let dependencies = serde_json::to_value(
        store
            .dependencies(
                p,
                w,
                a,
                nv_authority_pg::dependencies::Quotas {
                    osv_query: 9,
                    licence: 9,
                    registry: 9,
                },
            )
            .await
            .map_err(fail)?
            .map_err(fail)?,
    )?;
    for lookup in [&query, &record] {
        let receipt = dependencies
            .pointer("/lookups")
            .and_then(serde_json::Value::as_array)
            .and_then(|all| {
                all.iter()
                    .find(|one| one.pointer("/lookupId") == Some(&serde_json::json!(lookup)))
            })
            .and_then(|one| one.pointer("/answerSha256"));
        assert_eq!(
            receipt,
            Some(&serde_json::json!("e".repeat(64))),
            "{lookup} has its receipt: {dependencies}"
        );
    }

    // The other states, each on a scan of its own.
    let claims: Claims<'_> = &[(GHSA, Some(CVE))];
    for (installation, state) in (3131_u64..).zip(["unasked", "unavailable", "checked", "stale"]) {
        let ready = self::ready(&store, &scratch, installation).await?;
        decide(&store, &ready, &["osv"]).await?;
        read_manifest(&store, &ready.scan, &ready.lease).await?;
        let mut lease = ready.lease.clone();
        match state {
            "unavailable" => {
                charged(charge(&store, &ready.scan, &lease, naming(&[LODASH], 9)).await?)?;
            }
            "checked" => {
                let (query, _) =
                    charged(charge(&store, &ready.scan, &lease, naming(&[LODASH], 9)).await?)?;
                store
                    .record_lookup(&query, osv(NAMED, &[GHSA]), CORRELATION)
                    .await
                    .map_err(fail)?
                    .map_err(fail)?;
            }
            "stale" => {
                advised(&store, &ready.scan, &lease).await?;
                lease = claimed_again(&store, &scratch, &ready.scan).await?;
                read_blob(&store, &ready.scan, &lease).await?;
            }
            _ => {}
        }
        assert_eq!(
            publish_findings(&store, &ready, &lease, vec![dependency("f-state", claims)]).await?,
            Verdict::Go,
            "{state}"
        );
        let mut owner = scratch.owner().await?;
        let kept: (String, i64, i64) = sqlx::query_as(
            "SELECT f.advisory_binding, count(a.advisory_id), count(a.cve)
               FROM nv_code_scan_findings f LEFT JOIN nv_code_scan_finding_advisories a USING (scan_id, finding_id)
              WHERE f.scan_id = $1::uuid GROUP BY f.advisory_binding",
        )
        .bind(&ready.scan)
        .fetch_one(&mut owner)
        .await?;
        owner.close().await?;
        assert_eq!(kept, (state.to_owned(), i64::from(state == "checked"), 0));
    }
    scratch.drop().await
}

/// Every claim, whoever makes it, sweeps what no scan can use again: what
/// manifests stated to an attempt that is over, and answers past their time
/// in any workspace, one that scans no more too. What a running attempt
/// reads and an answer still fresh stay.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_claim_sweeps_what_no_scan_can_use_any_more() -> Outcome {
    let mut scratch = Scratch::new().await?;
    let store = writer(&mut scratch, PATIENT).await?;
    let over = ready(&store, &scratch, 3140).await?;
    let running = ready(&store, &scratch, 3141).await?;
    for one in [&over, &running] {
        read_manifest(&store, &one.scan, &one.lease).await?;
    }
    assert_eq!(
        publish_findings(&store, &over, &over.lease, Vec::new()).await?,
        Verdict::Go
    );
    let mut owner = scratch.owner().await?;
    sqlx::query(
        "INSERT INTO nv_dependency_lookup_cache(workspace_id, source, request_key, fetched_at, expires_at, http_status, body, body_sha256)
         SELECT s.workspace_id, 'osv', repeat(k.key, 64), now() - interval '2 days', now() + k.left_, 200, '{}', repeat('e', 64)
           FROM nv_code_scans s, (VALUES ('a', interval '-1 second'), ('b', interval '1 hour')) AS k(key, left_)",
    )
    .execute(&mut owner)
    .await?;
    let none = store
        .claim_scan(
            "race-sweep",
            "lease-provenance-sweep-0123456789abcdef01234",
            60,
            RULESET,
            CORRELATION,
        )
        .await
        .map_err(fail)?;
    assert!(none.is_none(), "nothing to claim");
    let manifests: Vec<String> =
        sqlx::query_scalar("SELECT scan_id::text FROM nv_code_scan_manifests")
            .fetch_all(&mut owner)
            .await?;
    assert_eq!(
        manifests,
        [running.scan.as_str()],
        "the running attempt's stays"
    );
    let fresh: Vec<(String, i64)> = sqlx::query_as(
        "SELECT left(request_key, 1), count(DISTINCT workspace_id) FROM nv_dependency_lookup_cache GROUP BY 1",
    )
    .fetch_all(&mut owner)
    .await?;
    assert_eq!(
        fresh,
        [("b".to_owned(), 2)],
        "expired answers of both workspaces went"
    );
    owner.close().await?;
    scratch.drop().await
}

/// A selection stands while its installation is suspended or its proof has
/// lapsed, and covers nothing then: the assessment says both apart, and says
/// the same of the authority as the relationships read of the same moment.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_selection_without_a_current_authority_says_so_in_every_read() -> Outcome {
    let mut scratch = Scratch::new().await?;
    let store = writer(&mut scratch, PATIENT).await?;
    // A suspended installation fences its connection: `stale`, its grants standing.
    let suspended = "UPDATE nv_asset_connections SET state = 'stale', reason = 'installation_suspended' WHERE workspace_id = $1::uuid";
    let lapsed = "UPDATE nv_asset_grants SET issued_at = now() - interval '31 days', proof_verified_at = now() - interval '31 days', expires_at = now() - interval '1 day' WHERE workspace_id = $1::uuid";
    for (installation, change) in [(3150, suspended), (3151, lapsed)] {
        let ready = ready(&store, &scratch, installation).await?;
        assert_eq!(
            read_and_publish(&store, &ready, "f-one").await?,
            Verdict::Go
        );
        let (p, w, a) = (&ready.owner.principal, &ready.owner.workspace, &ready.asset);
        let both = async || -> Result<(bool, bool, bool), Failure> {
            let standing = store
                .findings(p, w, Some(a))
                .await
                .map_err(fail)?
                .map_err(fail)?;
            let one = standing.assets.first().ok_or("the asset")?;
            let doc = store
                .relationships(p, w, a)
                .await
                .map_err(fail)?
                .map_err(fail)?;
            let verified = doc
                .edges
                .iter()
                .any(|edge| edge.basis == nv_authority_pg::relationships::Basis::Verified);
            Ok((one.selected, one.authority_current, verified))
        };
        assert_eq!(both().await?, (true, true, true));
        let mut owner = scratch.owner().await?;
        sqlx::query(change).bind(w).execute(&mut owner).await?;
        owner.close().await?;
        assert_eq!(both().await?, (true, false, false), "{change}");
    }
    scratch.drop().await
}

fn sha256(text: &str) -> String {
    use std::fmt::Write;
    Sha256::digest(text)
        .iter()
        .fold(String::new(), |mut out, byte| {
            let _ = write!(out, "{byte:02x}");
            out
        })
}

/// The build's schema is every migration in `db/migrations`, in order, each
/// with its checksum, or the baseline and those after it: one added, or one
/// changed, without moving the build's constants fails here, before any plane
/// ships.
#[test]
fn the_schema_is_the_migrations() -> Outcome {
    for (made_new, digest) in [false, true].into_iter().zip(SCHEMA_DIGESTS) {
        let lineage = common::lineage(made_new)?;
        assert_eq!(lineage.last().map(|(id, _)| id.as_str()), Some(SCHEMA));
        let lines: Vec<_> = lineage
            .iter()
            .map(|(id, text)| format!("{id}:{}", sha256(text)))
            .collect();
        assert_eq!(sha256(&lines.join("\n")), digest, "made new: {made_new}");
    }
    Ok(())
}

/// Has the record say that exactly these migrations were applied.
async fn put_record(owner: &mut PgConnection, lineage: &[(String, String)]) -> Outcome {
    let (ids, sums): (Vec<_>, Vec<_>) = lineage
        .iter()
        .map(|(id, text)| (id.clone(), sha256(text)))
        .unzip();
    sqlx::raw_sql("TRUNCATE nv_schema_migrations")
        .execute(&mut *owner)
        .await?;
    sqlx::query("INSERT INTO nv_schema_migrations(migration_id, checksum) SELECT * FROM unnest($1::text[], $2::text[])")
        .bind(&ids)
        .bind(&sums)
        .execute(owner)
        .await?;
    Ok(())
}

/// The plane works only on the schema it was built for, whichever way it was
/// made: a newer or an older newest migration, one missing beneath the
/// newest, one applied with another checksum, one of the other lineage, or a
/// migration running (the runner's lock held), and it neither starts nor
/// claims, and a claim sweeps nothing. Both stores hold
/// to it. Back at its schema, it claims again.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_plane_holds_to_its_schema() -> Outcome {
    let mut scratch = Scratch::new().await?;
    let store = writer(&mut scratch, PATIENT).await?;
    let reader = scratch.reader().await?;
    let sessions = AuthorityStore::connect_lazy(&reader, PATIENT).map_err(fail)?;
    let ready = ready(&store, &scratch, 7).await?;
    let mut owner = scratch.owner().await?;
    // Its worker gone and the backoff past: the scan is claimable again.
    sqlx::query(LAPSED_PAST_BACKOFF)
        .bind(&ready.scan)
        .execute(&mut owner)
        .await?;
    let claim = || {
        store.claim_scan(
            "race-test",
            "lease-schema-0123456789abcdef0123456789",
            60,
            RULESET,
            CORRELATION,
        )
    };
    let held = "SELECT state || ':' || attempts || ':' || lease_expires_at::text FROM nv_code_scans WHERE scan_id = $1::uuid";
    let before: String = sqlx::query_scalar(held)
        .bind(&ready.scan)
        .fetch_one(&mut owner)
        .await?;
    assert_eq!(store.verify_schema().await, Ok(()));
    assert_eq!(sessions.verify_schema().await, Ok(()));
    assert!(!*store.schema_moved().borrow());

    // The migration runner's lock, held as it holds it while it applies.
    sqlx::query("SELECT pg_advisory_lock(562935221)")
        .execute(&mut owner)
        .await?;
    assert_eq!(store.verify_schema().await, Err(StoreError::Migrating));
    assert_eq!(sessions.verify_schema().await, Err(StoreError::Migrating));
    assert_eq!(claim().await.map(|_| ()), Err(StoreError::Migrating));
    assert!(
        !*store.schema_moved().borrow(),
        "a migration running is not a schema moved"
    );
    sqlx::query("SELECT pg_advisory_unlock(562935221)")
        .execute(&mut owner)
        .await?;
    // A backup holds the lock shared: it keeps the runner out, and no plane.
    sqlx::query("SELECT pg_advisory_lock_shared(562935221)")
        .execute(&mut owner)
        .await?;
    assert_eq!(store.verify_schema().await, Ok(()));
    sqlx::query("SELECT pg_advisory_unlock_shared(562935221)")
        .execute(&mut owner)
        .await?;

    // Each case is made in the record itself, of a database of either lineage, and undone after it.
    for made_new in [false, true] {
        let (lineage, other) = (common::lineage(made_new)?, common::lineage(!made_new)?);
        let id = |found: Option<&(String, String)>| found.map(|(id, _)| id.clone()).ok_or("a file");
        let (first, others) = (id(lineage.first())?, id(other.first())?);
        let beneath = id(lineage.iter().rev().nth(1))?;
        let extra = |id: &str| {
            format!(
                "INSERT INTO nv_schema_migrations(migration_id, checksum) VALUES ('{id}', 'fixture')"
            )
        };
        let gone =
            |id: &str| format!("DELETE FROM nv_schema_migrations WHERE migration_id = '{id}'");
        let cases = [
            (
                extra("999_newer"),
                StoreError::Schema(Some("999_newer".to_owned())),
            ),
            (gone(SCHEMA), StoreError::Schema(Some(beneath.clone()))),
            (gone(&beneath), StoreError::SchemaRecord),
            (
                format!(
                    "UPDATE nv_schema_migrations SET checksum = repeat('0', 64) WHERE migration_id = '{first}'"
                ),
                StoreError::SchemaRecord,
            ),
            (extra("044_another"), StoreError::SchemaRecord),
            (extra(&others), StoreError::SchemaRecord),
            (
                "DELETE FROM nv_schema_migrations".to_owned(),
                StoreError::Schema(None),
            ),
        ];
        for (change, problem) in cases {
            put_record(&mut owner, &lineage).await?;
            assert_eq!(
                (store.verify_schema().await, sessions.verify_schema().await),
                (Ok(()), Ok(())),
                "before {change}"
            );
            sqlx::raw_sql(sqlx::AssertSqlSafe(change.as_str()))
                .execute(&mut owner)
                .await?;
            assert_eq!(
                (
                    store.verify_schema().await,
                    sessions.verify_schema().await,
                    claim().await.map(|_| ())
                ),
                (
                    Err(problem.clone()),
                    Err(problem.clone()),
                    Err(problem.clone())
                ),
                "{change}"
            );
            assert!(problem.schema_moved(), "{change}");
        }
        put_record(&mut owner, &lineage).await?;
    }
    assert!(*store.schema_moved().borrow(), "the plane is told to stop");
    let after: String = sqlx::query_scalar(held)
        .bind(&ready.scan)
        .fetch_one(&mut owner)
        .await?;
    assert_eq!(after, before, "a refused claim swept and claimed nothing");

    assert_eq!(store.verify_schema().await, Ok(()));
    let claimed = claim().await.map_err(fail)?.ok_or("a claim")?;
    assert_eq!(claimed.scan_id, ready.scan);
    owner.close().await?;
    scratch.drop().await
}

/// Not the claim alone: a worker's steps, an owner's changes and a site's
/// are refused while a migration runs or once the schema moved, and write
/// nothing. An owner's reads go on. A provider's event waits for the
/// migration instead, and is applied when it ends at this build's schema.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn every_write_holds_to_its_schema_and_no_read_does() -> Outcome {
    let mut scratch = Scratch::new().await?;
    let store = writer(&mut scratch, PATIENT).await?;
    let ready = ready(&store, &scratch, 1300).await?;
    let (p, w) = (ready.owner.principal.clone(), ready.owner.workspace.clone());
    let other = selected(&store, &ready.owner, 1300, 102).await?;
    let mut owner = scratch.owner().await?;
    let counted = "SELECT (SELECT string_agg(state || cancel_requested || lease_expires_at::text, ',') FROM nv_code_scans)
                          || ':' || (SELECT count(*) FROM nv_asset_audit) || ':' || (SELECT count(*) FROM nv_asset_sites)";
    let before: String = sqlx::query_scalar(counted).fetch_one(&mut owner).await?;
    let refused_with = || async {
        let mut answers = vec![
            store
                .heartbeat(&ready.scan, &ready.lease, 60, None, running, CORRELATION)
                .await
                .map(|_| ()),
            store
                .publish_scan(
                    &ready.scan,
                    &ready.lease,
                    RULESET,
                    Vec::new(),
                    coverage(),
                    publishing,
                    CORRELATION,
                )
                .await
                .map(|_| ()),
            store
                .cancel_scan(&p, &w, &ready.scan, CORRELATION)
                .await
                .map(|_| ()),
            store
                .deselect(&p, &w, &other.0, CORRELATION)
                .await
                .map(|_| ()),
            store
                .register_site(
                    &p,
                    &w,
                    SiteKind::Domain,
                    "example.com",
                    Policy::Customer,
                    CORRELATION,
                )
                .await
                .map(|_| ()),
        ];
        answers.dedup();
        answers
    };
    let owner_sees = || async {
        let scans = store.scans(&p, &w, &ready.asset).await.map(|a| a.is_ok());
        let one = store.scan(&p, &w, &ready.scan).await.map(|a| a.is_ok());
        let held = store.overview(&p, &w).await.map(|a| a.is_ok());
        let found = store.findings(&p, &w, None).await.map(|a| a.is_ok());
        [scans, one, held, found]
    };

    sqlx::raw_sql("SELECT pg_advisory_lock(562935221)")
        .execute(&mut owner)
        .await?;
    assert_eq!(refused_with().await, [Err(StoreError::Migrating)]);
    assert_eq!(owner_sees().await, [Ok(true), Ok(true), Ok(true), Ok(true)]);
    let removed = {
        let (store, installation) = (store.clone(), ready.installation);
        tokio::spawn(async move {
            store
                .apply_event(
                    "gate-delivery",
                    &issuer_id(APP),
                    "installation_repositories",
                    "removed",
                    Some(installation),
                    &"0".repeat(64),
                    effect(
                        ConnectionState::Verified,
                        &ProviderEvent::RepositoriesRemoved(vec![102]),
                    ),
                    CORRELATION,
                )
                .await
        })
    };
    let waited = someone_waits(&scratch).await?;
    let during: String = sqlx::query_scalar(counted).fetch_one(&mut owner).await?;
    sqlx::raw_sql("SELECT pg_advisory_unlock(562935221)")
        .execute(&mut owner)
        .await?;
    assert!(waited, "the event waits for the migration");
    assert_eq!(during, before, "and nothing is written while it runs");
    let applied = removed.await.map_err(fail)?.map_err(fail)?;
    assert!(
        matches!(
            applied,
            nv_authority_pg::assets::EventOutcome::Applied { .. }
        ),
        "{applied:?}"
    );

    let settled: String = sqlx::query_scalar(counted).fetch_one(&mut owner).await?;
    sqlx::raw_sql(
        "INSERT INTO nv_schema_migrations(migration_id, checksum) VALUES ('999_newer', 'fixture')",
    )
    .execute(&mut owner)
    .await?;
    let moved = StoreError::Schema(Some("999_newer".to_owned()));
    assert_eq!(refused_with().await, [Err(moved)]);
    assert_eq!(owner_sees().await, [Ok(true), Ok(true), Ok(true), Ok(true)]);
    let after: String = sqlx::query_scalar(counted).fetch_one(&mut owner).await?;
    assert_eq!(after, settled, "a refused write leaves nothing");
    owner.close().await?;
    scratch.drop().await
}

/// Under the store's own bounds (a statement two seconds, a call three), a
/// claim, a request and a list are answered with ten thousand scans waiting in
/// a thousand workspaces and a hundred thousand ended ones kept. The rows are
/// copies of real scans, of workspaces and assets that only they name.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_deep_queue_and_a_long_history_are_answered_in_time() -> Outcome {
    let mut scratch = Scratch::new().await?;
    let store = writer(&mut scratch, Limits::DEFAULT).await?;
    let (alice, _) = bound(&store, &scratch, 1900, &[1, 2]).await?;
    let asset = selected(&store, &alice, 1900, 1).await?;
    let first = ask(&store, &alice, &asset, "deep-key-01")
        .await?
        .map_err(fail)?;
    let mut owner = scratch.owner().await?;
    sqlx::raw_sql(
        "SET session_replication_role = replica;
         SET jit = off;
         CREATE TEMP TABLE places AS SELECT n, gen_random_uuid() AS workspace FROM generate_series(1, 1000) n;
         INSERT INTO nv_account_workspaces(workspace_id, kind, owner_principal_id) SELECT workspace, 'personal', gen_random_uuid() FROM places;
         INSERT INTO nv_code_scans
         SELECT r.* FROM nv_code_scans s, places p, generate_series(1, 10) q,
           LATERAL jsonb_populate_record(s, jsonb_build_object('scan_id', gen_random_uuid(), 'workspace_id', p.workspace, 'asset_id', gen_random_uuid(),
             'idempotency_key', 'deep-' || p.n || '-' || q, 'requested_at', now() - make_interval(secs => 20000 - p.n * 10 - q))) r;
         INSERT INTO nv_code_scans
         SELECT r.* FROM nv_code_scans s, places p, generate_series(1, 100) q,
           LATERAL (SELECT now() - make_interval(hours => q, secs => p.n) AS at) t,
           LATERAL jsonb_populate_record(s, jsonb_build_object('scan_id', gen_random_uuid(), 'workspace_id', p.workspace, 'asset_id', gen_random_uuid(),
             'idempotency_key', 'past-' || p.n || '-' || q, 'state', 'failed', 'reason', 'engine_error', 'stage', 'finished', 'failed_stage', 'analysing',
             'attempts', 1, 'requested_at', t.at, 'started_at', t.at, 'claimed_at', t.at, 'finished_at', t.at)) r
          WHERE s.idempotency_key = 'deep-key-01';
         SET session_replication_role = DEFAULT;
         ANALYZE nv_code_scans;",
    )
    .execute(&mut owner)
    .await?;
    let kept: Vec<(String, i64)> =
        sqlx::query_as("SELECT state, count(*) FROM nv_code_scans GROUP BY state ORDER BY state")
            .fetch_all(&mut owner)
            .await?;
    assert_eq!(
        kept,
        [
            ("failed".to_owned(), 100_000),
            ("queued".to_owned(), 10_001)
        ]
    );
    owner.close().await?;

    let mut slowest = Duration::ZERO;
    let mut timed = |at: std::time::Instant| slowest = slowest.max(at.elapsed());
    for n in 0..RUNNING_SCANS {
        let at = std::time::Instant::now();
        let lease = format!("lease-deep-{n}-0123456789abcdef0123456789");
        store
            .claim_scan("deep-test", &lease, 60, RULESET, CORRELATION)
            .await
            .map_err(fail)?
            .ok_or("a claim")?;
        timed(at);
    }
    let at = std::time::Instant::now();
    let other = selected(&store, &alice, 1900, 2).await?;
    ask(&store, &alice, &other, "deep-key-02")
        .await?
        .map_err(fail)?;
    timed(at);
    let at = std::time::Instant::now();
    let listed = store
        .scans(&alice.principal, &alice.workspace, &asset.0)
        .await
        .map_err(fail)?
        .map_err(fail)?;
    timed(at);
    assert_eq!(
        listed.first().map(|one| one.scan_id.as_str()),
        Some(first.scan_id.as_str())
    );
    assert!(slowest < Limits::DEFAULT.read, "{slowest:?}");
    scratch.drop().await
}

/// The repository `repository` of the installation, selected by its owner:
/// its asset, and the authority and epoch a scan of it is admitted under.
async fn selected(
    store: &AssetStore,
    alice: &Account,
    installation: u64,
    repository: u64,
) -> Result<(String, String, u64), Failure> {
    let named = format!("octo-{installation}/repo-{repository}");
    let asset = store
        .overview(&alice.principal, &alice.workspace)
        .await
        .map_err(fail)?
        .map_err(fail)?
        .repositories
        .iter()
        .find(|one| one.full_name == named)
        .ok_or("the repository")?
        .asset_id
        .clone();
    store
        .select(&alice.principal, &alice.workspace, &asset, CORRELATION)
        .await
        .map_err(fail)?
        .map_err(fail)?;
    let found = store
        .authority(
            Some((&alice.principal, &alice.workspace)),
            &alice.workspace,
            &asset,
        )
        .await
        .map_err(fail)?
        .map_err(fail)?
        .ok_or("an authority")?;
    Ok((asset, found.grant.authority_id.clone(), found.grant.epoch))
}

/// A request for a scan of a selected asset under this key, as the control
/// plane makes it once it has admitted the request.
async fn ask(
    store: &AssetStore,
    alice: &Account,
    (asset, authority, epoch): &(String, String, u64),
    key: &str,
) -> Result<Result<ScanView, Refused>, Failure> {
    let admitted = Admitted {
        asset_id: asset,
        authority_id: authority,
        authority_epoch: *epoch,
        idempotency_key: key,
        branch: "main",
        commit_sha: COMMIT,
        asked: std::time::Instant::now(),
        engine_version: "3.0.0",
        ruleset: "uranus-3.0.0",
        budget: Budget::DEFAULT,
    };
    let judge = |now: Option<&Authorised>| now.map(|_| ()).ok_or("authority_changed");
    store
        .enqueue_scan(
            &alice.principal,
            &alice.workspace,
            &admitted,
            judge,
            CORRELATION,
        )
        .await
        .map_err(fail)
}

/// Admission holds a workspace to `LIVE_SCANS_PER_WORKSPACE` scans queued or
/// running. A request past it is refused and audited and records nothing; a
/// retry of an admitted request is still answered with its scan; a queued scan
/// says how many of its workspace's queued before it; a cancelled scan frees
/// its place, and a running one holds it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_request_past_the_workspace_bound_records_nothing() -> Outcome {
    let mut scratch = Scratch::new().await?;
    let store = writer(&mut scratch, PATIENT).await?;
    let room = usize::try_from(LIVE_SCANS_PER_WORKSPACE)?;
    let repositories: Vec<u64> =
        (1..=u64::from(LIVE_SCANS_PER_WORKSPACE).saturating_add(2)).collect();
    let (alice, _) = bound(&store, &scratch, 1600, &repositories).await?;
    let mut assets = Vec::new();
    for repository in &repositories {
        assets.push(selected(&store, &alice, 1600, *repository).await?);
    }
    let (within, beyond) = assets.split_at_checked(room).ok_or("the assets")?;
    let [past, after] = beyond else {
        return Err("two assets past the bound".into());
    };
    let mut scans = Vec::new();
    for (n, asset) in within.iter().enumerate() {
        let scan = ask(&store, &alice, asset, &format!("bound-key-{n:02}"))
            .await?
            .map_err(fail)?;
        assert_eq!(
            (scan.state.as_str(), scan.queued_ahead),
            ("queued", Some(i32::try_from(n)?)),
            "a queued scan says how many of its workspace's queued before it"
        );
        scans.push(scan.scan_id);
    }
    assert_eq!(
        ask(&store, &alice, past, "bound-key-past").await?,
        Err(Refused::QueueFull)
    );
    let first = within.first().ok_or("an asset")?;
    let oldest = scans.first().ok_or("a scan")?.clone();
    let again = ask(&store, &alice, first, "bound-key-00")
        .await?
        .map_err(fail)?;
    assert_eq!(again.scan_id, oldest, "a retry is answered with its scan");
    let mut owner = scratch.owner().await?;
    let (recorded, live): (i64, i64) = sqlx::query_as(
        "SELECT count(*) FILTER (WHERE asset_id = $2::uuid), count(*) FILTER (WHERE state IN ('queued', 'running'))
           FROM nv_code_scans WHERE workspace_id = $1::uuid",
    )
    .bind(&alice.workspace)
    .bind(&past.0)
    .fetch_one(&mut owner)
    .await?;
    let audited: Vec<(String, String)> = sqlx::query_as(
        "SELECT decision, reason FROM nv_asset_audit WHERE asset_id = $1::uuid AND stage = 'admission'",
    )
    .bind(&past.0)
    .fetch_all(&mut owner)
    .await?;
    owner.close().await?;
    assert_eq!(
        (recorded, live),
        (0, i64::from(LIVE_SCANS_PER_WORKSPACE)),
        "the refused request recorded no scan"
    );
    assert_eq!(
        audited,
        [("deny".to_owned(), "scan_queue_full".to_owned())],
        "and is audited"
    );

    // A cancelled scan leaves the queue, and its place is another's.
    assert_eq!(
        store
            .cancel_scan(&alice.principal, &alice.workspace, &oldest, CORRELATION)
            .await
            .map_err(fail)?,
        Ok("cancelled".to_owned())
    );
    let admitted = ask(&store, &alice, past, "bound-key-past")
        .await?
        .map_err(fail)?;
    assert_eq!(
        (admitted.state.as_str(), admitted.queued_ahead),
        ("queued", Some(i32::try_from(room.saturating_sub(1))?))
    );
    // A running scan holds its place as a queued one does.
    let claimed = store
        .claim_scan(
            "bound-test",
            "lease-bound-0123456789abcdef0123456789",
            60,
            RULESET,
            CORRELATION,
        )
        .await
        .map_err(fail)?
        .ok_or("a claim")?;
    assert_eq!(
        Some(&claimed.scan_id),
        scans.get(1),
        "the oldest queued is claimed"
    );
    let (running, _, _) = store
        .scan(&alice.principal, &alice.workspace, &claimed.scan_id)
        .await
        .map_err(fail)?
        .map_err(fail)?;
    assert_eq!(
        (running.state.as_str(), running.queued_ahead),
        ("running", None)
    );
    assert_eq!(
        ask(&store, &alice, after, "bound-key-after").await?,
        Err(Refused::QueueFull)
    );
    scratch.drop().await
}

/// The claim is fair between workspaces: a workspace with a backlog has its
/// oldest scan taken, then another workspace's, requested after the whole
/// backlog, is taken before the rest of it; with a lease each, the older
/// request goes first again. With [`RUNNING_SCANS`] running, a worker is
/// given nothing and the plane knows why, until one ends.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_workspace_backlog_does_not_starve_another() -> Outcome {
    let mut scratch = Scratch::new().await?;
    let store = writer(&mut scratch, PATIENT).await?;
    let backlog: Vec<u64> = (1..=u64::from(LIVE_SCANS_PER_WORKSPACE)).collect();
    let (busy, _) = bound(&store, &scratch, 1700, &backlog).await?;
    let (quiet, _) = bound(&store, &scratch, 1710, &[1, 2]).await?;
    let mut waiting = Vec::new();
    for repository in &backlog {
        let asset = selected(&store, &busy, 1700, *repository).await?;
        let scan = ask(&store, &busy, &asset, &format!("busy-key-{repository:02}"))
            .await?
            .map_err(fail)?;
        waiting.push(scan.scan_id);
    }
    let mut others = Vec::new();
    for repository in [1, 2] {
        let asset = selected(&store, &quiet, 1710, repository).await?;
        let scan = ask(
            &store,
            &quiet,
            &asset,
            &format!("quiet-key-{repository:02}"),
        )
        .await?
        .map_err(fail)?;
        others.push(scan.scan_id);
    }
    let lease = |n: u32| format!("lease-fair-{n}-0123456789abcdef0123456789");
    let mut claimed = Vec::new();
    assert_eq!(
        store.queue().worker_asked_at,
        None,
        "no worker has asked yet"
    );
    for n in 0..RUNNING_SCANS {
        let one = store
            .claim_scan("fair-test", &lease(n), 60, RULESET, CORRELATION)
            .await
            .map_err(fail)?
            .ok_or("a claim")?;
        claimed.push(one.scan_id);
        assert!(!store.queue().full && store.queue().worker_asked_at.is_some());
    }
    let past = store
        .claim_scan("fair-test", &lease(8), 60, RULESET, CORRELATION)
        .await
        .map_err(fail)?;
    assert!(past.is_none() && store.queue().full, "every place is taken");
    store
        .end_scan(
            claimed.first().ok_or("a claim")?,
            &lease(0),
            Ending::Failed,
            "engine_error",
            CORRELATION,
        )
        .await
        .map_err(fail)?
        .map_err(fail)?;
    let next = store
        .claim_scan("fair-test", &lease(9), 60, RULESET, CORRELATION)
        .await
        .map_err(fail)?
        .ok_or("a place came free")?;
    claimed.push(next.scan_id);
    let expected: Vec<String> = [
        waiting.first(),
        others.first(),
        waiting.get(1),
        others.get(1),
        waiting.get(2),
    ]
    .into_iter()
    .map(|scan| scan.cloned().ok_or("a scan"))
    .collect::<Result<_, _>>()?;
    assert_eq!(
        claimed, expected,
        "the workspace with fewer live leases goes first, then the older request"
    );
    scratch.drop().await
}

/// One worker, which ends a scan before it claims the next, holds no lease
/// when it claims: the workspace served longest ago or never still goes
/// first, so a backlog asked for earlier holds nobody off.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn one_worker_serves_workspaces_in_turn() -> Outcome {
    let mut scratch = Scratch::new().await?;
    let store = writer(&mut scratch, PATIENT).await?;
    let (busy, _) = bound(&store, &scratch, 1720, &[1, 2, 3, 4]).await?;
    let (quiet, _) = bound(&store, &scratch, 1730, &[1, 2]).await?;
    let mut waiting = Vec::new();
    for (who, installation, repositories) in
        [(&busy, 1720, vec![1, 2, 3, 4]), (&quiet, 1730, vec![1, 2])]
    {
        for repository in repositories {
            let asset = selected(&store, who, installation, repository).await?;
            let key = format!("turn-key-{installation}-{repository:02}");
            let scan = ask(&store, who, &asset, &key).await?.map_err(fail)?;
            waiting.push((scan.scan_id, (installation, repository)));
        }
    }
    let mut served = Vec::new();
    for n in 0..waiting.len() {
        let lease = format!("lease-turn-{n}-0123456789abcdef0123456789");
        let one = store
            .claim_scan("one-worker", &lease, 60, RULESET, CORRELATION)
            .await
            .map_err(fail)?
            .ok_or("a claim")?;
        store
            .end_scan(
                &one.scan_id,
                &lease,
                Ending::Failed,
                "engine_error",
                CORRELATION,
            )
            .await
            .map_err(fail)?
            .map_err(fail)?;
        let (_, whose) = waiting
            .iter()
            .find(|(scan, _)| *scan == one.scan_id)
            .ok_or("a scan asked for")?;
        served.push(*whose);
    }
    assert_eq!(
        served,
        [
            (1720, 1),
            (1730, 1),
            (1720, 2),
            (1730, 2),
            (1720, 3),
            (1720, 4)
        ],
        "in turn, each workspace's own in the order asked"
    );
    scratch.drop().await
}

/// Two claims at once do not both take from one workspace: while the first
/// has chosen and not committed, a second is given nothing, at once, and
/// when it asks again it reads what the first took and serves the other
/// workspace.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn claims_at_once_are_fair_between_workspaces() -> Outcome {
    let mut scratch = Scratch::new().await?;
    let store = writer(&mut scratch, PATIENT).await?;
    let (busy, _) = bound(&store, &scratch, 1740, &[1, 2]).await?;
    let (quiet, _) = bound(&store, &scratch, 1750, &[1]).await?;
    let mut asked = Vec::new();
    for (who, installation, repository) in [(&busy, 1740, 1), (&busy, 1740, 2), (&quiet, 1750, 1)] {
        let asset = selected(&store, who, installation, repository).await?;
        let key = format!("at-once-{installation}-{repository}");
        asked.push(ask(&store, who, &asset, &key).await?.map_err(fail)?.scan_id);
    }
    // The first claim waits where it records what it took: that row names the workspace.
    let mut owner = scratch.owner().await?;
    sqlx::raw_sql("BEGIN").execute(&mut owner).await?;
    sqlx::query("SELECT 1 FROM nv_account_workspaces WHERE workspace_id = $1::uuid FOR UPDATE")
        .bind(&busy.workspace)
        .execute(&mut owner)
        .await?;
    let claim = |n: u32| {
        let store = store.clone();
        async move {
            let lease = format!("lease-at-once-{n}-0123456789abcdef0123456789");
            store
                .claim_scan("at-once", &lease, 60, RULESET, CORRELATION)
                .await
                .map(|found| found.map(|one| one.scan_id))
                .map_err(fail)
        }
    };
    let first = tokio::spawn(claim(1));
    let waited = someone_waits(&scratch).await?;
    let second = claim(2).await?;
    sqlx::raw_sql("COMMIT").execute(&mut owner).await?;
    owner.close().await?;
    assert!(waited, "the first claim has chosen and not committed");
    assert_eq!(second, None, "the second is not kept waiting");
    let first = first.await.map_err(fail)??;
    let again = claim(3).await?;
    assert_eq!(
        (first.as_ref(), again.as_ref()),
        (asked.first(), asked.get(2)),
        "one of each workspace's"
    );
    scratch.drop().await
}

/// Many workers at once hold [`RUNNING_SCANS`] between them, no more: the
/// scans past it stay queued, and the next is given out once one ends.
#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn claims_at_once_hold_the_running_bound() -> Outcome {
    let mut scratch = Scratch::new().await?;
    let store = writer(&mut scratch, PATIENT).await?;
    let past = u64::from(RUNNING_SCANS).saturating_add(3);
    let repositories: Vec<u64> = (1..=past).collect();
    for installation in [1760, 1770] {
        let (who, _) = bound(&store, &scratch, installation, &repositories).await?;
        for repository in &repositories {
            let asset = selected(&store, &who, installation, *repository).await?;
            let key = format!("cap-{installation}-{repository}-key");
            ask(&store, &who, &asset, &key).await?.map_err(fail)?;
        }
    }
    let workers: Vec<_> = (0..past.saturating_mul(2))
        .map(|n| {
            let store = store.clone();
            tokio::spawn(async move {
                let lease = format!("lease-cap-{n:02}-0123456789abcdef0123456789");
                // As a worker does: asked again when given nothing, until the plane is full.
                for _ in 0..200 {
                    let found = store
                        .claim_scan("cap-test", &lease, 60, RULESET, CORRELATION)
                        .await
                        .map_err(|e| format!("{e:?}"))?;
                    if let Some(one) = found {
                        return Ok(Some((one.scan_id, lease)));
                    }
                    if store.queue().full {
                        return Ok(None);
                    }
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
                Err("neither a scan nor a full plane".to_owned())
            })
        })
        .collect();
    let mut taken = Vec::new();
    for worker in workers {
        taken.extend(worker.await.map_err(fail)??);
    }
    let mut owner = scratch.owner().await?;
    let live: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM nv_code_scans WHERE state = 'running' AND lease_expires_at > now()",
    )
    .fetch_one(&mut owner)
    .await?;
    owner.close().await?;
    assert_eq!(
        (taken.len(), live),
        (usize::try_from(RUNNING_SCANS)?, i64::from(RUNNING_SCANS))
    );
    let (scan, lease) = taken.first().ok_or("a scan")?;
    store
        .end_scan(scan, lease, Ending::Failed, "engine_error", CORRELATION)
        .await
        .map_err(fail)?
        .map_err(fail)?;
    let next = store
        .claim_scan(
            "cap-test",
            "lease-cap-next-0123456789abcdef0123456789",
            60,
            RULESET,
            CORRELATION,
        )
        .await
        .map_err(fail)?;
    assert!(next.is_some(), "a place that came free is given out");
    scratch.drop().await
}

/// A retry is a turn like a first attempt: a workspace whose workers died
/// does not have all its retries served before another workspace's scan.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_workspaces_retries_take_their_turn() -> Outcome {
    let mut scratch = Scratch::new().await?;
    let store = writer(&mut scratch, PATIENT).await?;
    let (unlucky, _) = bound(&store, &scratch, 1780, &[1, 2, 3]).await?;
    let (other, _) = bound(&store, &scratch, 1790, &[1, 2]).await?;
    let request = |who: Account, installation: u64, repository: u64| {
        let store = store.clone();
        async move {
            let asset = selected(&store, &who, installation, repository).await?;
            let key = format!("retry-{installation}-{repository}-key");
            Ok::<_, Failure>(
                ask(&store, &who, &asset, &key)
                    .await?
                    .map_err(fail)?
                    .scan_id,
            )
        }
    };
    let claim = |n: usize| {
        let store = store.clone();
        async move {
            let lease = format!("lease-retry-{n}-0123456789abcdef0123456789");
            let one = store
                .claim_scan("retry-test", &lease, 60, RULESET, CORRELATION)
                .await
                .map_err(fail)?
                .ok_or("a claim")?;
            Ok::<_, Failure>((one.scan_id, lease))
        }
    };
    let finish = |(scan, lease): (String, String)| {
        let store = store.clone();
        async move {
            store
                .end_scan(&scan, &lease, Ending::Failed, "engine_error", CORRELATION)
                .await
                .map_err(fail)?
                .map_err(fail)?;
            Ok::<_, Failure>(scan)
        }
    };
    let mut lost = Vec::new();
    for repository in [1, 2, 3] {
        let scan = request(unlucky.clone(), 1780, repository).await?;
        assert_eq!(claim(lost.len()).await?.0, scan);
        lost.push(scan);
    }
    let first = request(other.clone(), 1790, 1).await?;
    assert_eq!(finish(claim(3).await?).await?, first);
    // Its three workers are gone and the backoff is past; the other workspace asks again.
    for scan in &lost {
        lapse(&scratch, scan, RETRY_BACKOFF_SECONDS + 1).await?;
    }
    let second = request(other, 1790, 2).await?;
    let mut served = Vec::new();
    for n in 4..8 {
        served.push(finish(claim(n).await?).await?);
    }
    let turn = served
        .iter()
        .position(|scan| *scan == second)
        .ok_or("the other workspace's scan is served")?;
    assert_eq!(turn, 1, "after one retry, not after all three: {served:?}");
    scratch.drop().await
}

/// Only time under a lease is charged to a scan: an hour with no worker
/// leaves the retry its budget, less what the first attempt held. A scan
/// whose attempts used it all is ended by the next claim, says it will not
/// be tried again meanwhile, and is not given out for nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn time_without_a_worker_is_not_charged() -> Outcome {
    let mut scratch = Scratch::new().await?;
    let store = writer(&mut scratch, PATIENT).await?;
    let ready = ready(&store, &scratch, 1810).await?;
    let claim = |n: u32| {
        let store = store.clone();
        async move {
            let lease = format!("lease-outage-{n}-0123456789abcdef0123456789");
            store
                .claim_scan("outage-test", &lease, 60, RULESET, CORRELATION)
                .await
                .map(|found| found.map(|one| one.remaining_seconds))
                .map_err(fail)
        }
    };
    lapse(&scratch, &ready.scan, 3_600).await?;
    held_for(&scratch, &ready.scan, 60).await?;
    assert_eq!(claim(1).await?, Some(540), "the outage is not charged");
    // The second attempt holds the rest of it.
    lapse(&scratch, &ready.scan, 1).await?;
    held_for(&scratch, &ready.scan, 540).await?;
    let waiting = view_of(&store, &ready).await?;
    assert_eq!(
        (waiting.state.as_str(), waiting.retry_at),
        ("running", None),
        "no retry is promised"
    );
    assert_eq!(claim(2).await?, None);
    let ended = view_of(&store, &ready).await?;
    assert_eq!(
        (ended.state.as_str(), ended.reason.as_str(), ended.attempts),
        ("failed", "time_budget", 2)
    );
    scratch.drop().await
}

/// With no worker at all, an owner still ends a scan whose worker is gone:
/// its place and its repository's are free at once, the record says where it
/// stood, and no result of it can land after. A scan whose lease holds is
/// asked to stop, as before.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_owner_ends_a_lapsed_scan_with_no_worker() -> Outcome {
    let mut scratch = Scratch::new().await?;
    let store = writer(&mut scratch, PATIENT).await?;
    let ready = ready(&store, &scratch, 1820).await?;
    let cancel = || async {
        store
            .cancel_scan(
                &ready.owner.principal,
                &ready.owner.workspace,
                &ready.scan,
                CORRELATION,
            )
            .await
            .map_err(fail)?
            .map_err(fail)
    };
    assert_eq!(cancel().await?, "running", "its worker is asked to stop");
    lapse(&scratch, &ready.scan, 1).await?;
    assert_eq!(cancel().await?, "cancelled", "its worker is gone");
    let ended = view_of(&store, &ready).await?;
    assert_eq!(
        (
            ended.state.as_str(),
            ended.reason.as_str(),
            ended.failed_stage.as_deref(),
            ended.stage.as_str(),
            ended.finished_at.is_some()
        ),
        ("cancelled", "cancelled", Some("listing"), "finished", true)
    );
    assert_eq!(
        trail(&scratch, &ready.scan).await?,
        said(&[("attempt_started", "claimed"), ("cancelled", "listing")])
    );
    assert_eq!(
        publish(&store, &ready, publishing)
            .await
            .map_err(|e| e.to_string()),
        Err("Unknown".to_owned()),
        "a worker that comes back holds nothing and publishes nothing"
    );
    let found = store
        .authority(
            Some((&ready.owner.principal, &ready.owner.workspace)),
            &ready.owner.workspace,
            &ready.asset,
        )
        .await
        .map_err(fail)?
        .map_err(fail)?
        .ok_or("an authority")?;
    let asset = (
        ready.asset.clone(),
        found.grant.authority_id.clone(),
        found.grant.epoch,
    );
    let again = ask(&store, &ready.owner, &asset, "after-the-lapse-key")
        .await?
        .map_err(fail)?;
    assert_ne!(again.scan_id, ready.scan, "the repository can be scanned");
    scratch.drop().await
}

/// Requests at once cannot pass the bound between them: lined up behind the
/// workspace's admission, then let go together, one takes the last place and
/// the rest are refused, each audited.
#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn admissions_at_once_hold_the_workspace_bound() -> Outcome {
    let mut scratch = Scratch::new().await?;
    let store = writer(&mut scratch, PATIENT).await?;
    let room = usize::try_from(LIVE_SCANS_PER_WORKSPACE.saturating_sub(1))?;
    let repositories: Vec<u64> =
        (1..=u64::from(LIVE_SCANS_PER_WORKSPACE).saturating_add(5)).collect();
    let (alice, _) = bound(&store, &scratch, 1800, &repositories).await?;
    let mut assets = Vec::new();
    for repository in &repositories {
        assets.push(selected(&store, &alice, 1800, *repository).await?);
    }
    let (filled, contending) = assets.split_at_checked(room).ok_or("the assets")?;
    for (n, asset) in filled.iter().enumerate() {
        ask(&store, &alice, asset, &format!("full-key-{n:02}"))
            .await?
            .map_err(fail)?;
    }
    // The workspace's admissions are held while every request starts.
    let mut owner = scratch.owner().await?;
    sqlx::raw_sql("BEGIN").execute(&mut owner).await?;
    sqlx::query("SELECT pg_advisory_xact_lock(hashtext('nv.scan-admission'), hashtext($1))")
        .bind(&alice.workspace)
        .execute(&mut owner)
        .await?;
    let asking: Vec<_> = contending
        .iter()
        .enumerate()
        .map(|(n, asset)| {
            let (store, alice, asset) = (store.clone(), alice.clone(), asset.clone());
            tokio::spawn(async move {
                ask(&store, &alice, &asset, &format!("contend-key-{n:02}")).await
            })
        })
        .collect();
    let waited = at_least_waiting(&scratch, i64::try_from(contending.len())?).await?;
    sqlx::raw_sql("COMMIT").execute(&mut owner).await?;
    owner.close().await?;
    let mut answers = Vec::new();
    for one in asking {
        answers.push(one.await.map_err(fail)??);
    }
    assert!(waited, "every request waited for the workspace's admission");
    let admitted = answers.iter().filter(|answer| answer.is_ok()).count();
    let refused = answers
        .iter()
        .filter(|answer| **answer == Err(Refused::QueueFull))
        .count();
    assert_eq!(
        (admitted, refused),
        (1, contending.len().saturating_sub(1)),
        "one takes the last place ({answers:?})"
    );
    let mut owner = scratch.owner().await?;
    let (live, denied): (i64, i64) = sqlx::query_as(
        "SELECT (SELECT count(*) FROM nv_code_scans WHERE workspace_id = $1::uuid AND state IN ('queued', 'running')),
                (SELECT count(*) FROM nv_asset_audit
                  WHERE workspace_id = $1::uuid AND stage = 'admission' AND decision = 'deny' AND reason = 'scan_queue_full')",
    )
    .bind(&alice.workspace)
    .fetch_one(&mut owner)
    .await?;
    owner.close().await?;
    assert_eq!(
        (live, denied),
        (
            i64::from(LIVE_SCANS_PER_WORKSPACE),
            i64::try_from(contending.len().saturating_sub(1))?
        )
    );
    scratch.drop().await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_owner_reads_relationships_of_one_asset_only() -> Outcome {
    use nv_authority_pg::relationships::{Basis, Relationships, SCHEMA};
    const WHY: &str = "why-text-kept-out-of-the-neural";
    const FIX: &str = "fix-text-kept-out-of-the-neural";
    let mut scratch = Scratch::new().await?;
    let store = writer(&mut scratch, PATIENT).await?;
    let first = ready(&store, &scratch, 2900).await?;
    let (alice, asset) = (&first.owner, first.asset.as_str());

    // The scan reads its file and publishes two findings of one rule, with an explanation and a fix.
    read_blob(&store, &first.scan, &first.lease).await?;
    let explained = |id: &str| Finding {
        why: WHY.to_owned(),
        fix: FIX.to_owned(),
        ..finding(id)
    };
    store
        .publish_scan(
            &first.scan,
            &first.lease,
            RULESET,
            vec![explained("f-one"), explained("f-two")],
            serde_json::json!({
                "filesInTree": 1, "eligible": 1, "read": 1, "unreadable": 0, "skipped": {},
                "treeTruncated": false, "complete": true, "limits": []
            }),
            publishing,
            CORRELATION,
        )
        .await
        .map_err(fail)?
        .map_err(fail)?;
    store
        .decide_finding(
            &alice.principal,
            &alice.workspace,
            Decide {
                asset_id: asset,
                finding_id: "f-one",
                disposition: "false_positive",
                reason: "a fixture",
                expires_at: None,
                idempotency_key: "decide-neural-0001",
            },
            CORRELATION,
        )
        .await
        .map_err(fail)?
        .map_err(fail)?;
    let read = |principal: &str, workspace: &str, asset: &str| {
        let (store, principal, workspace, asset) = (
            store.clone(),
            principal.to_owned(),
            workspace.to_owned(),
            asset.to_owned(),
        );
        async move {
            store
                .relationships(&principal, &workspace, &asset)
                .await
                .map_err(fail)
        }
    };
    let relations = |doc: &Relationships, relation: &str, basis: Basis| {
        doc.edges
            .iter()
            .filter(|edge| edge.relation == relation && edge.basis == basis)
            .count()
    };

    let doc = read(&alice.principal, &alice.workspace, asset)
        .await?
        .map_err(fail)?;
    assert_eq!((doc.schema, doc.asset_id.as_str()), (SCHEMA, asset));
    assert!(
        doc.as_of.len() == 20 && doc.as_of.ends_with('Z') && doc.as_of.get(10..11) == Some("T"),
        "asOf is the snapshot's time: {}",
        doc.as_of
    );
    let verified: Vec<_> = doc
        .edges
        .iter()
        .filter(|edge| edge.basis == Basis::Verified)
        .collect();
    assert!(
        verified.len() == 1
            && verified
                .iter()
                .all(|edge| edge.relation == "lists" && edge.evidence.record == "nv_asset_grants"),
        "only the grant's listing is verified: {verified:?}"
    );
    for relation in ["scanned_by", "read", "found", "decided"] {
        assert!(
            relations(&doc, relation, Basis::Observed) >= 1,
            "{relation} is observed"
        );
    }
    assert_eq!(relations(&doc, "found", Basis::Observed), 2);
    assert_eq!(relations(&doc, "same_rule", Basis::Inferred), 1);
    let decided = format!("finding:{asset}/f-one");
    assert!(
        doc.edges
            .iter()
            .any(|edge| edge.relation == "about" && edge.target == decided),
        "the triage record is joined to its finding by what it names, not by its time"
    );
    assert!(
        doc.limits.iter().all(|bound| !bound.truncated),
        "{:?}",
        doc.limits
    );
    let text = serde_json::to_string(&doc)?;
    for kept_out in [WHY, FIX, CORRELATION] {
        assert!(
            !text.contains(kept_out),
            "{kept_out} is not in the document"
        );
    }

    // Another workspace's owner, an id that names nothing, and a stranger to the workspace.
    let mut owner = scratch.owner().await?;
    let bob = account(&mut owner).await?;
    let other: String = sqlx::query_scalar(
        "SELECT asset_id::text FROM nv_asset_repositories WHERE workspace_id = $1::uuid AND asset_id <> $2::uuid LIMIT 1",
    )
    .bind(&alice.workspace)
    .bind(asset)
    .fetch_one(&mut owner)
    .await?;
    owner.close().await?;
    assert_eq!(
        read(&bob.principal, &bob.workspace, asset).await?.err(),
        Some(Refused::Unknown)
    );
    assert_eq!(
        read(
            &alice.principal,
            &alice.workspace,
            "00000000-0000-4000-8000-000000000000"
        )
        .await?
        .err(),
        Some(Refused::Unknown)
    );
    assert_eq!(
        read(&bob.principal, &alice.workspace, asset).await?.err(),
        Some(Refused::NotOwner)
    );

    // Another repository of the same workspace holds none of this one's records.
    let beside = read(&alice.principal, &alice.workspace, &other)
        .await?
        .map_err(fail)?;
    let theirs: Vec<&str> = beside.nodes.iter().map(|node| node.id.as_str()).collect();
    assert!(
        theirs.iter().all(|id| !id.contains(first.scan.as_str())
            && !id.contains("f-one")
            && !id.contains("f-two")),
        "{theirs:?}"
    );

    // Disconnected: the listing is no longer verified, and the history is still read.
    store
        .disconnect(
            &alice.principal,
            &alice.workspace,
            &first.connection,
            CORRELATION,
        )
        .await
        .map_err(fail)?
        .map_err(fail)?;
    let after = read(&alice.principal, &alice.workspace, asset)
        .await?
        .map_err(fail)?;
    assert!(after.edges.iter().all(|edge| edge.basis != Basis::Verified));
    assert!(
        after
            .unknown
            .iter()
            .any(|one| (one.part, one.reason) == ("authority", "no_verified_authority"))
    );
    assert_eq!(
        after
            .nodes
            .iter()
            .filter(|node| node.kind == "finding")
            .count(),
        2,
        "the findings are history, still shown"
    );
    scratch.drop().await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_delivery_under_an_issuer_not_registered_changes_nothing() -> Outcome {
    use nv_authority_pg::assets::EventOutcome;
    const INSTALLATION: u64 = 3000;
    let mut scratch = Scratch::new().await?;
    let store = writer(&mut scratch, PATIENT).await?;
    let (_alice, connection) = bound(&store, &scratch, INSTALLATION, &[101, 102]).await?;
    let state = || {
        let connection = connection.clone();
        let scratch = &scratch;
        async move {
            let mut owner = scratch.owner().await?;
            let seen: String = sqlx::query_scalar(
                "SELECT concat_ws(':', state, epoch, revision,
                        (SELECT count(*) FROM nv_asset_repositories r WHERE r.connection_id = c.connection_id AND r.presence = 'listed'))
                   FROM nv_asset_connections c WHERE connection_id = $1::uuid",
            )
            .bind(&connection)
            .fetch_one(&mut owner)
            .await?;
            owner.close().await?;
            Ok::<String, Failure>(seen)
        }
    };
    let deliveries = |key: &'static str| {
        let scratch = &scratch;
        async move {
            let mut owner = scratch.owner().await?;
            let found: Vec<String> = sqlx::query_scalar(
                "SELECT issuer_id || ':' || outcome FROM nv_asset_webhook_deliveries WHERE delivery_id = $1",
            )
            .bind(key)
            .fetch_all(&mut owner)
            .await?;
            owner.close().await?;
            Ok::<Vec<String>, Failure>(found)
        }
    };
    let before = state().await?;
    let narrowing = effect(
        ConnectionState::Verified,
        &ProviderEvent::RepositoriesRemoved(vec![101]),
    );

    // A second provider's delivery, for this very installation number: its issuer is not registered, so nothing is kept.
    let foreign = store
        .apply_event(
            "d-synthetic-1",
            "synthetic-app:1",
            "access",
            "removed",
            Some(INSTALLATION),
            &"0".repeat(64),
            narrowing.clone(),
            CORRELATION,
        )
        .await;
    assert!(foreign.is_err(), "{foreign:?}");
    assert_eq!(deliveries("d-synthetic-1").await?, Vec::<String>::new());
    assert_eq!(state().await?, before, "the connection is unchanged");

    // GitHub's issuer, for an installation no connection holds: recorded, unmatched, nothing changed.
    let unmatched = store
        .apply_event(
            "d-github-1",
            &issuer_id(APP),
            "installation_repositories",
            "removed",
            Some(999),
            &"1".repeat(64),
            narrowing,
            CORRELATION,
        )
        .await
        .map_err(fail)?;
    assert!(
        matches!(unmatched, EventOutcome::Unmatched),
        "{unmatched:?}"
    );
    assert_eq!(
        deliveries("d-github-1").await?,
        [format!("{}:unmatched", issuer_id(APP))]
    );
    assert_eq!(state().await?, before);
    scratch.drop().await
}
