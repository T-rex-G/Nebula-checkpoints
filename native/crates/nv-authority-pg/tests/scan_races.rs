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
use nv_authority_pg::assets::{AssetStore, Authorised, Observation, RepositoryFacts};
use nv_authority_pg::scans::{
    Admitted, Budget, Delivered, Ending, Finding, Listing, Step, TreeFile, Verdict,
};
use nv_authority_pg::{Limits, StoreError};
use sqlx::Connection;
use sqlx::postgres::PgConnection;

mod common;

use common::{ASSET_WRITES, Account, Failure, Outcome, Scratch, account};

const APP: u64 = 42;
const CORRELATION: &str = "test:race";
const COMMIT: &str = "1111111111111111111111111111111111111111";
const RULESET: &str = "abababababababababababababababababababababababababababababababab";
const BLOB: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

/// Bounds long enough that a test's own pause never ends a transaction; the
/// production bounds are held to in `a_wait_past_the_bound_fails_closed_and_is_retried`.
const PATIENT: Limits = Limits {
    max_connections: 8,
    acquire: Duration::from_secs(5),
    statement: Duration::from_secs(15),
    read: Duration::from_secs(30),
};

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
            [101_u64, 102]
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
    scan_of(store, alice, connection, installation, 101).await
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
        commit_sha: COMMIT,
        engine_version: "3.0.0",
        ruleset: "uranus-3.0.0",
        budget: Budget {
            files: 10,
            bytes: 10_000,
            seconds: 600,
            attempts: 3,
        },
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
        .claim_scan("race-test", &lease, 60, RULESET)
        .await
        .map_err(fail)?
        .ok_or("a claim")?;
    if claimed.scan_id != scan {
        return Err("the claim is the scan just queued".into());
    }
    let listing = Listing {
        files: vec![TreeFile {
            path: "a.js".to_owned(),
            kind: "blob".to_owned(),
            sha: Some(BLOB.to_owned()),
            size: Some(6),
        }],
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

/// Whether some session of the scratch database waits on a lock now (a row
/// or an advisory lock), asked of the database for up to five seconds.
async fn someone_waits(scratch: &Scratch) -> Result<bool, Failure> {
    at_least_waiting(scratch, 1).await
}

/// Whether `count` sessions of the scratch database wait on a lock at once,
/// asked of the database for up to five seconds.
async fn at_least_waiting(scratch: &Scratch, count: i64) -> Result<bool, Failure> {
    let mut owner = scratch.owner().await?;
    for _ in 0..50 {
        let waiting: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM pg_stat_activity WHERE datname = current_database() AND wait_event_type = 'Lock'",
        )
        .fetch_one(&mut owner)
        .await?;
        if waiting >= count {
            owner.close().await?;
            return Ok(true);
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    owner.close().await?;
    Ok(false)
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
                sqlx::query("UPDATE nv_code_scans SET lease_expires_at = clock_timestamp() - interval '1 second' WHERE scan_id = $1::uuid")
                    .bind(&ready.scan)
                    .execute(&mut owner)
                    .await?;
                let taken = store
                    .claim_scan(
                        "race-other",
                        "lease-other-0123456789abcdef0123456789",
                        60,
                        RULESET,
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
        .filter(|answer| {
            matches!(
                answer,
                Ok((
                    _,
                    Verdict::Go,
                    Some(nv_authority_pg::scans::Reserve::Granted)
                ))
            )
        })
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
                commit_sha: COMMIT,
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
    assert_eq!(
        asked,
        Err(nv_authority_pg::assets::Refused::AuthorityChanged)
    );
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
    sqlx::query("UPDATE nv_code_scans SET lease_expires_at = clock_timestamp() - interval '1 second' WHERE scan_id = $1::uuid")
        .bind(&first.scan)
        .execute(&mut owner)
        .await?;
    owner.close().await?;
    let lease = "lease-second-attempt-0123456789abcdef0123".to_owned();
    let claimed = store
        .claim_scan("race-second", &lease, 60, RULESET)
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
    sqlx::query("UPDATE nv_code_scans SET lease_expires_at = clock_timestamp() - interval '1 second' WHERE scan_id = $1::uuid")
        .bind(&other.scan)
        .execute(&mut owner)
        .await?;
    owner.close().await?;
    let again = "lease-second-attempt-of-other-0123456789ab".to_owned();
    store
        .claim_scan("race-second", &again, 60, RULESET)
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
                commit_sha: COMMIT,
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
    assert_eq!(
        asked.map(|view| view.scan_id),
        Err(nv_authority_pg::assets::Refused::NotOwner)
    );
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
