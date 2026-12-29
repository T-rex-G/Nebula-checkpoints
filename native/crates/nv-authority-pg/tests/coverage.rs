//! How far the repositories of a workspace were read, how old that is, and what
//! was listed and named of their packages (NX-9), against PostgreSQL: each sum
//! against what it is made of, and each part against what was made of it here.

// Each test is one scenario, read top to bottom.
#![allow(clippy::too_many_lines)]

use nv_authority_pg::posture::{Age, Components, Coverage, Files, Inventory, Posture};
use serde_json::{Value, json};

mod common;

use common::scanned::{CORRELATION, World, fail};
use common::{Account, Failure, Outcome};

/// A result that read so many of its ten eligible files.
fn read(files: i64, inventoried: bool) -> Value {
    json!({
        "complete": files == 10, "treeTruncated": false, "inventoryComplete": inventoried, "limits": [], "eligible": 10, "read": files,
        "unreadable": i32::from(files != 10), "skipped": { "oversize": 2 }, "ineligible": { "unsupported": 5 }, "waived": "listed",
    })
}

impl World {
    async fn set(&mut self, statement: String) -> Outcome {
        let done = sqlx::raw_sql(sqlx::AssertSqlSafe(statement));
        done.execute(&mut self.owner).await?;
        Ok(())
    }

    /// A result of so many days ago.
    async fn result(
        &mut self,
        who: &Account,
        asset: &str,
        ago: i32,
        says: &Value,
        listed: usize,
    ) -> Outcome {
        let states = [
            ("lodash", "4.17.20", "lock"),
            ("left-pad", "1.0.0", "range"),
        ];
        self.scan_saying(who, asset, 1, says, Some(listed), &states)
            .await?;
        self.set(format!(
            "UPDATE nv_code_scans SET requested_at = now() - interval '{ago} days 1 hour', started_at = now() - interval '{ago} days 1 hour', claimed_at = now() - interval '{ago} days 1 hour',
                    finished_at = now() - interval '{ago} days 1 hour' WHERE asset_id = '{asset}';
             UPDATE nv_asset_repositories SET head_checked_at = now() - interval '{ago} days 1 hour' WHERE asset_id = '{asset}'"
        ))
        .await
    }

    /// A later scan, that ended or stands so.
    async fn later(&mut self, asset: &str, state: &str) -> Outcome {
        self.set(format!(
            "INSERT INTO nv_code_scans(scan_id, workspace_id, asset_id, authority_id, authority_epoch, requested_by, idempotency_key, commit_sha, engine, engine_version, ruleset, state, reason, stage,
                                       failed_stage, attempts, max_attempts, budget_files, budget_bytes, budget_seconds, requested_at, started_at, claimed_at, finished_at)
             SELECT gen_random_uuid(), g.workspace_id, g.asset_id, g.authority_id, g.epoch, g.grantee_principal_id, 'later-{state}', repeat('b', 40), 'uranus', '3.0.0', 'test', '{state}',
                    CASE '{state}' WHEN 'queued' THEN 'admitted' ELSE 'worker_failed' END, CASE '{state}' WHEN 'queued' THEN 'queued' ELSE 'finished' END, CASE '{state}' WHEN 'failed' THEN 'reading' END,
                    CASE '{state}' WHEN 'queued' THEN 0 ELSE 1 END, 3, 10, 1000, 60, now(), CASE '{state}' WHEN 'failed' THEN now() END, CASE '{state}' WHEN 'failed' THEN now() END,
                    CASE '{state}' WHEN 'failed' THEN now() END
               FROM nv_asset_grants g WHERE g.asset_id = '{asset}' AND g.state = 'verified'"
        ))
        .await
    }

    async fn of(&self, who: &Account, asset: Option<&str>) -> Result<Posture, Failure> {
        let read = self.store.posture(&who.principal, &who.workspace, asset, 7);
        read.await.map_err(fail)?.map_err(fail)
    }
}

/// Each repository is in one part, by its latest scan whatever became of it;
/// and a result is one of now only where nothing says otherwise.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn each_repository_is_in_one_part() -> Outcome {
    let mut world = World::new().await?;
    let (alice, hers) = world.owner_of(7, 10).await?;
    let (bob, his) = world.owner_of(8, 1).await?;
    let [
        never,
        whole,
        part,
        failed,
        waits,
        old,
        moved,
        lapsed,
        given_up,
        weeks,
    ] = hers.as_slice()
    else {
        return Err("ten repositories".into());
    };
    let all = read(10, true);
    for (asset, ago, says, listed) in [
        (whole, 0, &all, 2),
        (part, 3, &read(7, false), 2),
        (failed, 0, &all, 2),
        (waits, 0, &all, 2),
        (old, 31, &all, 9),
        (moved, 0, &all, 2),
        (lapsed, 0, &all, 2),
        (given_up, 0, &all, 2),
        (
            weeks,
            20,
            &json!({ "complete": true, "treeTruncated": false }),
            2,
        ),
    ] {
        world.result(&alice, asset, ago, says, listed).await?;
    }
    world
        .result(&bob, his.first().ok_or("his")?, 0, &all, 2)
        .await?;
    world.later(failed, "failed").await?;
    world.later(waits, "queued").await?;
    world.set(format!(
        "UPDATE nv_asset_repositories SET head_sha = repeat('c', 40), head_checked_at = now() WHERE asset_id = '{moved}';
         UPDATE nv_asset_grants SET proof_verified_at = now() - interval '2 days', issued_at = now() - interval '2 days', expires_at = now() - interval '1 minute' WHERE asset_id = '{lapsed}'"
    ))
    .await?;
    let gone = world
        .store
        .deselect(&alice.principal, &alice.workspace, given_up, CORRELATION);
    gone.await.map_err(fail)?.map_err(fail)?;

    let posture = world.of(&alice, None).await?;
    let age = |up_to_days, count| Age { up_to_days, count };
    assert_eq!(
        posture.coverage,
        Coverage {
            repositories: 9,
            // The one read lately, the old one, the one that moved, the one that lapsed, and the one of before files were counted.
            complete: 5,
            partial: 1,
            unsuccessful: 1,
            running: 1,
            never: 1,
            // The one of now, and the part of three days ago. The one of three weeks ago is silent of what the repository waives.
            current: 2,
            not_current: 6,
            files: Files {
                eligible: 70,
                read: 67,
                unsupported: 35,
                oversize: 14,
                unreadable: 1,
                of: 7,
            },
            ages: vec![
                age(Some(1), 5),
                age(Some(7), 1),
                age(Some(30), 1),
                age(None, 1)
            ],
        }
    );
    let told = &posture.coverage;
    let parts = [
        told.complete,
        told.partial,
        told.unsuccessful,
        told.running,
        told.never,
    ];
    assert_eq!(parts.iter().sum::<i64>(), told.repositories);
    let ages: i64 = told.ages.iter().map(|age| age.count).sum();
    assert_eq!(
        (ages, told.current + told.not_current),
        (8, 8),
        "each result once"
    );

    // Nine listed and two kept is no whole inventory, and neither is one that a scan says was not, or that says nothing.
    assert_eq!(
        posture.inventory,
        Inventory {
            of: 8,
            whole: 5,
            packages: 23,
            kept: 16
        }
    );
    let one = world.of(&alice, Some(part)).await?;
    assert_eq!(
        (
            one.coverage.repositories,
            one.coverage.partial,
            one.inventory.of
        ),
        (1, 1, 1)
    );
    let none = world.of(&alice, Some(never)).await?;
    let nothing = Inventory {
        of: 0,
        whole: 0,
        packages: 0,
        kept: 0,
    };
    assert_eq!((none.coverage.never, none.inventory), (1, nothing));
    assert_eq!(world.of(&bob, None).await?.coverage.repositories, 1);
    world.end().await
}

/// A version is counted once for a repository however many advisories name it:
/// as affected where any says so, and with a fix where each of those names one.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_version_is_counted_once_however_many_name_it() -> Outcome {
    let mut world = World::new().await?;
    let (alice, hers) = world.owner_of(7, 3).await?;
    let (bob, his) = world.owner_of(8, 1).await?;
    let [one, two, given_up] = hers.as_slice() else {
        return Err("three repositories".into());
    };
    let all = read(10, true);
    for (who, asset) in [
        (&alice, one),
        (&alice, two),
        (&alice, given_up),
        (&bob, his.first().ok_or("his")?),
    ] {
        world.result(who, asset, 0, &all, 2).await?;
        // Name, version, advisory, state, whether a manifest asks for it, for development alone, what mends it, whether it ended.
        world.set(format!(
            "INSERT INTO nv_workspace_advisories(workspace_id, advisory_id, revision, modified, severity, summary, known_since, since)
             SELECT '{0}', 'GHSA-' || n, repeat('d', 64), now(), 'high', 'Synthetic', now(), now() FROM generate_series(1, 4) n ON CONFLICT DO NOTHING;
             INSERT INTO nv_asset_advisories(judgement_id, workspace_id, asset_id, advisory_id, revision, ecosystem, name, version, source, direct, dev, path, state, uncertain, fixed, brought, scan_id, since, ended_at,
                                             ended_reason)
             SELECT gen_random_uuid(), s.workspace_id, s.asset_id, a.id, repeat('d', 64), 'npm', a.name, a.version, 'lock', a.direct, a.dev, 'package-lock.json', a.state,
                    CASE WHEN a.state = 'possible' THEN 'declared' END, a.fixed, 'inventory', s.scan_id, now(), CASE WHEN a.ended THEN now() END, CASE WHEN a.ended THEN 'not_declared' END
               FROM nv_code_scans s, (VALUES
                    ('a', '1', 'GHSA-1', 'affected', true, false, '2', false), ('a', '1', 'GHSA-2', 'affected', true, false, NULL, false),
                    ('b', '1', 'GHSA-1', 'affected', false, true, '2', false), ('b', '1', 'GHSA-3', 'possible', false, true, NULL, false),
                    ('b', '2', 'GHSA-1', 'possible', false, false, '3', false),
                    ('c', '1', 'GHSA-4', 'affected', true, true, '2', true)) a(name, version, id, state, direct, dev, fixed, ended) WHERE s.asset_id = '{asset}'",
            who.workspace
        ))
        .await?;
    }
    let gone = world
        .store
        .deselect(&alice.principal, &alice.workspace, given_up, CORRELATION);
    gone.await.map_err(fail)?.map_err(fail)?;
    // Of a repository: a 1 and b 1 are affected, b 2 may be; a is asked for, b 1 is for development; only b 1 has a fix for all that affects it.
    let of_one = Components {
        affected: 2,
        possible: 1,
        direct: 1,
        dev: 1,
        fixable: 1,
    };
    let of_two = Components {
        affected: 4,
        possible: 2,
        direct: 2,
        dev: 2,
        fixable: 2,
    };
    assert_eq!(world.of(&alice, Some(one)).await?.components, of_one);
    assert_eq!(world.of(&alice, None).await?.components, of_two);
    assert_eq!(world.of(&bob, None).await?.components, of_one);
    world.end().await
}
