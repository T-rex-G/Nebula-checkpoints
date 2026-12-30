//! The posture of a workspace that holds a great deal (NX-9), against
//! PostgreSQL. What each statement goes through is taken from the database's
//! own account of it, and not from a clock: it grows with the repositories and
//! no faster. And what there is no time for is told as cut.

// Each test is one scenario, read top to bottom.
#![allow(clippy::too_many_lines)]

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use nv_authority_pg::Limits;
use nv_authority_pg::assets::AssetStore;
use serde_json::Value;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

mod common;

use common::scanned::{World, fail};
use common::{ASSET_WRITES, Account, Failure, Outcome, PATIENT};

/// All that the database said, on each connection that was made through here.
type Said = Arc<Mutex<Vec<Arc<Mutex<Vec<u8>>>>>>;

/// The address of a way to the database that writes down what it answers.
async fn overheard(address: &str) -> Result<(String, Said), Failure> {
    let (who, rest) = address.rsplit_once('@').ok_or("an address with a role")?;
    let (server, database) = rest.split_once('/').ok_or("an address with a database")?;
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let here = format!("{who}@{}/{database}", listener.local_addr()?);
    let (server, said) = (server.to_owned(), Said::default());
    let all = Arc::clone(&said);
    tokio::spawn(async move {
        while let Ok((client, _)) = listener.accept().await {
            let Ok(there) = TcpStream::connect(&server).await else {
                return;
            };
            let heard = Arc::new(Mutex::new(Vec::new()));
            if let Ok(mut all) = all.lock() {
                all.push(Arc::clone(&heard));
            }
            let (mut asks, mut told) = client.into_split();
            let (mut answers, mut asked) = there.into_split();
            tokio::spawn(async move { tokio::io::copy(&mut asks, &mut asked).await });
            tokio::spawn(async move {
                let mut part = vec![0; 65_536];
                while let Ok(some @ 1..) = answers.read(&mut part).await {
                    let part = part.get(..some).unwrap_or_default();
                    if let Ok(mut heard) = heard.lock() {
                        heard.extend_from_slice(part);
                    }
                    if told.write_all(part).await.is_err() {
                        return;
                    }
                }
            });
        }
    });
    Ok((here, said))
}

/// The accounts of its statements among what the database said on a connection.
fn accounts(mut said: &[u8]) -> Result<Vec<Value>, Failure> {
    let mut told = Vec::new();
    // The one letter that says that there is no encryption here.
    if said.first() == Some(&b'N') {
        said = said.get(1..).unwrap_or_default();
    }
    while let Some((head, rest)) = said.split_first_chunk::<5>() {
        let [kind, long @ ..] = *head;
        let long = usize::try_from(u32::from_be_bytes(long))?.saturating_sub(4);
        let Some((message, after)) = rest.split_at_checked(long) else {
            break;
        };
        said = after;
        if kind != b'N' {
            continue;
        }
        for field in message.split(|byte| *byte == 0) {
            let field = String::from_utf8_lossy(field);
            if let Some((_, plan)) = field.split_once("plan:\n") {
                told.push(serde_json::from_str(plan)?);
            }
        }
    }
    Ok(told)
}

/// How many rows a step of a plan and those below it went through, also those
/// that were of no use to it.
fn rows(plan: &Value) -> f64 {
    let of = |what: &str| plan.get(what).and_then(Value::as_f64).unwrap_or_default();
    let each = of("Actual Rows")
        + of("Rows Removed by Filter")
        + of("Rows Removed by Join Filter")
        + of("Rows Removed by Index Recheck");
    let below = plan.get("Plans").and_then(Value::as_array);
    each.max(1.0) * of("Actual Loops") + below.into_iter().flatten().map(rows).sum::<f64>()
}

impl World {
    async fn set(&mut self, statement: String) -> Outcome {
        let done = sqlx::raw_sql(sqlx::AssertSqlSafe(statement));
        done.execute(&mut self.owner).await?;
        Ok(())
    }

    /// Twelve results in each repository of a workspace, a day apart, of four
    /// findings each: every third has one in the place of another. Half of what
    /// stays was decided on.
    async fn history(&mut self, who: &Account) -> Outcome {
        let w = &who.workspace;
        self.set(format!(
            r#"INSERT INTO nv_code_scans(scan_id, workspace_id, asset_id, authority_id, authority_epoch, requested_by, idempotency_key, commit_sha, engine, engine_version, ruleset, ruleset_digest,
                                         state, reason, stage, attempts, max_attempts, budget_files, budget_bytes, budget_seconds, requested_at, started_at, claimed_at, finished_at, finding_count, coverage)
               SELECT gen_random_uuid(), g.workspace_id, g.asset_id, g.authority_id, g.epoch, g.grantee_principal_id, 'made-' || r || '-' || g.asset_id, lpad(to_hex(r), 40, '0'), 'uranus', '3.0.0', 'test', repeat('a', 64),
                      'succeeded', 'published', 'finished', 1, 3, 10, 1000, 60, t.at - interval '1 minute', t.at - interval '1 minute', t.at - interval '1 minute', t.at, 4,
                      jsonb_build_object('complete', true, 'waived', 'listed', 'eligible', 10, 'read', 10, 'limits', '[]'::jsonb, 'sla', '{{"critical": 7, "serious": 30, "warning": 90, "source": "default"}}'::jsonb,
                        'change', jsonb_build_object('alike', r > 1, 'since', CASE WHEN r > 1 THEN repeat('0', 40) END, 'added', (r > 1 AND r % 3 = 0)::int, 'gone', (r > 1 AND r % 3 = 0)::int))
                 FROM nv_asset_grants g CROSS JOIN generate_series(1, 12) r CROSS JOIN LATERAL (SELECT now() - make_interval(days => 12 - r, mins => 5) AS at) t WHERE g.workspace_id = '{w}' AND g.state = 'verified';
               INSERT INTO nv_code_scan_findings(scan_id, workspace_id, finding_id, asset_id, commit_sha, engine_version, ruleset, rule_id, category, severity, verdict, title, why, fix, path, line, evidence)
               SELECT s.scan_id, s.workspace_id, CASE WHEN k = 4 THEN 'moving-' || ('x' || right(s.commit_sha, 7))::bit(28)::int / 3 ELSE 'kept-' || k END, s.asset_id, s.commit_sha, '3.0.0', 'test', 'SEC-001', 'security',
                      (ARRAY['critical', 'serious', 'warning', 'critical'])[k], 'confirmed', 'Made', 'Made', 'Made', 'src/a.js', k, '{{}}'::jsonb
                 FROM nv_code_scans s CROSS JOIN generate_series(1, 4) k WHERE s.workspace_id = '{w}';
               INSERT INTO nv_code_finding_decisions(decision_id, workspace_id, asset_id, finding_id, disposition, reason, decided_by, decided_at, idempotency_key)
               SELECT gen_random_uuid(), g.workspace_id, g.asset_id, 'kept-2', 'false_positive', 'Synthetic', g.grantee_principal_id, now() - interval '3 days', 'made-' || g.asset_id FROM nv_asset_grants g WHERE g.workspace_id = '{w}'"#
        ))
        .await
    }
}

/// Four times as many repositories with as much in each are four times as much
/// to go through, in every statement. Where the database is given two lists to
/// join that a statement made itself, it cannot tell how long they are, and may
/// go through all of the one for each line of the other: that is sixteen times
/// as much, and of a thousand repositories more than there is time for.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn what_is_gone_through_grows_with_the_repositories_and_no_faster() -> Outcome {
    let mut world = World::new().await?;
    let (few, _) = world.owner_of(7, 16).await?;
    let (many, _) = world.owner_of(8, 64).await?;
    for who in [&few, &many] {
        world.history(who).await?;
    }
    world.set("ANALYZE".to_owned()).await?;
    let address = world.scratch.role(&ASSET_WRITES).await?;
    let role = address
        .split("//")
        .nth(1)
        .and_then(|rest| rest.split(':').next())
        .ok_or("a role")?;
    world
        .set(format!(
            "ALTER ROLE {role} SET session_preload_libraries = 'auto_explain'; ALTER ROLE {role} SET auto_explain.log_min_duration = 0; ALTER ROLE {role} SET auto_explain.log_analyze = on;
             ALTER ROLE {role} SET auto_explain.log_timing = off; ALTER ROLE {role} SET auto_explain.log_format = 'json'; ALTER ROLE {role} SET auto_explain.log_level = 'notice'"
        ))
        .await?;

    let mut went = Vec::new();
    for who in [&few, &many] {
        let (here, said) = overheard(&address).await?;
        let store = AssetStore::connect_lazy_in(&here, "public", PATIENT).map_err(fail)?;
        let read = store.posture(&who.principal, &who.workspace, None, 30);
        let told = read.await.map_err(fail)?.map_err(fail)?;
        let count: i64 = told.changes.days.iter().map(|day| day.results).sum();
        assert_eq!(usize::try_from(count)?, told.assets.len() * 12);
        assert!(!told.changes.moved.is_empty() && !told.first.is_empty());
        let mut through: BTreeMap<String, f64> = BTreeMap::new();
        let said = said.lock().map_err(|_| "what was said")?.clone();
        for one in said {
            for account in accounts(&one.lock().map_err(|_| "what was said")?)? {
                let text = account
                    .get("Query Text")
                    .and_then(Value::as_str)
                    .ok_or("a statement")?;
                *through.entry(text.to_owned()).or_default() +=
                    account.get("Plan").map_or(0.0, rows);
            }
        }
        assert!(through.len() > 12, "the database told of its statements");
        went.push(through);
    }
    let [few, many] = went.as_slice() else {
        return Err("two workspaces".into());
    };
    let mut faster = Vec::new();
    for (text, of_many) in many {
        let of_few = few.get(text).copied().unwrap_or_default();
        // A step more for each statement, whatever it finds.
        if *of_many > 5.0 * of_few + 200.0 {
            let what: String = text.split_whitespace().collect::<Vec<_>>().join(" ");
            faster.push(format!("{of_few} rows, then {of_many}: {what:.400}"));
        }
    }
    assert_eq!(faster, Vec::<String>::new());
    world.end().await
}

/// Where the results before are more than there is time to search, the answer
/// is given without what only they tell, and says so. The time is taken up here
/// by one old result, whose findings the database hands over after a minute.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn what_there_is_no_time_for_is_told_as_cut() -> Outcome {
    let mut world = World::new().await?;
    let (alice, hers) = world.owner_of(7, 2).await?;
    let [grave, back] = hers.as_slice() else {
        return Err("two repositories".into());
    };
    world.history(&alice).await?;
    // Ten in the one are graver than any in the other, so that the first to look at are known without its past.
    // In the other the latest result found again what the oldest had, which is past its day.
    world.set(format!(
        "DELETE FROM nv_code_finding_decisions;
         INSERT INTO nv_code_scan_findings(scan_id, workspace_id, finding_id, asset_id, commit_sha, engine_version, ruleset, rule_id, category, severity, verdict, title, why, fix, path, line, evidence)
         SELECT s.scan_id, s.workspace_id, 'grave-' || k, s.asset_id, s.commit_sha, '3.0.0', 'test', 'SEC-001', 'security', 'critical', 'confirmed', 'Made', 'Made', 'Made', 'src/a.js', k, '{{}}'::jsonb
           FROM nv_code_scans s CROSS JOIN generate_series(1, 10) k WHERE s.asset_id = '{grave}';
         DELETE FROM nv_code_scan_findings WHERE asset_id = '{back}' AND (finding_id <> 'kept-1' OR scan_id IN (SELECT s.scan_id FROM nv_code_scans s WHERE s.commit_sha NOT IN (lpad('1', 40, '0'), lpad('c', 40, '0'))));
         UPDATE nv_code_scan_findings SET severity = 'warning' WHERE asset_id = '{back}';
         UPDATE nv_code_scans SET finished_at = finished_at - interval '80 days', requested_at = requested_at - interval '80 days', started_at = started_at - interval '80 days', claimed_at = claimed_at - interval '80 days'
          WHERE asset_id = '{back}' AND commit_sha <> lpad('c', 40, '0')"
    ))
    .await?;
    let address = world.scratch.role(&ASSET_WRITES).await?;
    let plane = AssetStore::connect_lazy_in(&address, "public", Limits::DEFAULT).map_err(fail)?;
    let of_back = |told: &nv_authority_pg::posture::Posture| {
        let open = told.open.iter().filter(|one| one.asset_id == *back);
        open.map(|one| [one.open, one.overdue, one.soon, one.undated])
            .collect::<Vec<_>>()
    };
    let read = plane
        .posture(&alice.principal, &alice.workspace, None, 7)
        .await;
    let mut before = read.map_err(fail)?.map_err(fail)?;
    assert_eq!(of_back(&before), [[1, 1, 0, 0]], "past its day");
    assert!(!before.changes.moved_truncated);
    let again = before.changes.moved.iter().filter(|one| one.how == "back");
    assert_eq!(again.map(|one| one.count).sum::<i64>(), 1);

    let oldest: String = sqlx::query_scalar(
        "SELECT scan_id::text FROM nv_code_scans WHERE asset_id = $1::uuid ORDER BY finished_at LIMIT 1",
    )
    .bind(back)
    .fetch_one(&mut world.owner)
    .await?;
    world.set(format!(
        "CREATE POLICY slow ON nv_code_scan_findings AS RESTRICTIVE FOR SELECT USING (CASE WHEN scan_id = '{oldest}' THEN pg_sleep(60) IS NOT NULL ELSE true END)"
    ))
    .await?;
    // As long for each statement as a plane gives it, and time enough for a slow machine beside it.
    let limits = Limits {
        read: Duration::from_secs(12),
        ..Limits::DEFAULT
    };
    let plane = AssetStore::connect_lazy_in(&address, "public", limits).map_err(fail)?;
    let read = plane
        .posture(&alice.principal, &alice.workspace, None, 7)
        .await;
    let mut cut = read.map_err(fail)?.map_err(fail)?;
    assert_eq!(
        of_back(&cut),
        [[1, 0, 0, 1]],
        "it is open, and no day of it is known"
    );
    assert!(cut.changes.moved.is_empty() && cut.changes.moved_truncated);
    // All else is what it was.
    before.as_of.clone_from(&cut.as_of);
    before.changes.moved.clear();
    before.changes.moved_truncated = true;
    for one in before.open.iter_mut().chain(&mut cut.open) {
        (one.overdue, one.soon, one.undated) = (0, 0, 0);
    }
    assert_eq!(cut, before);
    world.end().await
}
