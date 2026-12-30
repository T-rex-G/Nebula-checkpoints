//! Where a workspace stands and what became of it over some days (NX-8,
//! ADR-128) against PostgreSQL. What each figure has to be is worked out here
//! from what the figure is defined as, by going through every result there is,
//! and not by a statement of the store.

// Each test is one scenario, read top to bottom.
#![allow(clippy::too_many_lines, clippy::arithmetic_side_effects)]
#![allow(clippy::many_single_char_names, clippy::similar_names)]

use std::collections::{BTreeMap, BTreeSet};

use nv_authority_pg::Limits;
use nv_authority_pg::advisories::Feed;
use nv_authority_pg::assets::{AssetStore, Refused};
use nv_authority_pg::assurance::Record;
use nv_authority_pg::findings::Decide;
use nv_authority_pg::posture::{
    AdvisoryCount, Followed, MAX_COMPARED, MAX_FIRST, MAX_MOVED, MAX_SOUGHT, Posture, Scans,
    WINDOWS,
};
use nv_manifests::advisory::Advisory;
use serde_json::{Value, json};

mod common;

use common::scanned::{CORRELATION, World, advisory, day, fail, whole_coverage};
use common::{ASSET_WRITES, Account, Failure, Outcome};

const DAY: i64 = 86_400;

/// A finding of a result: its id, how grave, and how sure.
type Found = BTreeMap<String, (&'static str, &'static str)>;

/// A result that was published: when, whether it read everything, by which
/// rules, and what it found.
#[derive(Clone)]
struct Made {
    at: i64,
    /// How many seconds before that it was asked for.
    took: i64,
    whole: bool,
    rules: u32,
    /// Whether it names the days to act.
    dated: bool,
    found: Found,
}

const SLA: [(&str, i64); 3] = [("critical", 7), ("serious", 30), ("warning", 90)];

fn found(rows: &[(&str, &'static str, &'static str)]) -> Found {
    rows.iter()
        .map(|(id, severity, verdict)| ((*id).to_owned(), (*severity, *verdict)))
        .collect()
}

/// What a result keeps of its change against the one before, as publishing it does.
fn change(before: Option<&Made>, now: &Made) -> Value {
    let missing = |of: &Found, from: &Found| of.keys().filter(|id| !from.contains_key(*id)).count();
    json!({
        "findings": now.found.len(), "complete": now.whole, "since": before.map(|_| "0".repeat(40)),
        "added": before.map_or(0, |before| missing(&now.found, &before.found)),
        "gone": before.map_or(0, |before| missing(&before.found, &now.found)),
        "alike": before.is_some_and(|before| before.whole && now.whole && before.rules == now.rules),
    })
}

/// The number of a day, `2026-12-26`, since 1970.
fn day_number(text: &str) -> Result<i64, Failure> {
    let mut parts = text.split('-').map(str::parse::<i64>);
    let mut next = || parts.next().ok_or("a part of the day is missing");
    let (year, month, day) = (next()??, next()??, next()??);
    let (year, month) = if month <= 2 {
        (year - 1, month + 9)
    } else {
        (year, month - 3)
    };
    let of_era = year.rem_euclid(400);
    let of_year = (153 * month + 2) / 5 + day - 1;
    Ok(
        year.div_euclid(400) * 146_097 + of_era * 365 + of_era / 4 - of_era / 100 + of_year
            - 719_468,
    )
}

impl World {
    /// So many hours ago, by the database's clock.
    async fn ago(&mut self, hours: i32) -> Result<String, Failure> {
        let ago = "SELECT to_char((now() - $1 * interval '1 hour') AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS\"Z\"')";
        let ago = sqlx::query_scalar(ago).bind(hours);
        Ok(ago.fetch_one(&mut self.owner).await?)
    }

    async fn clock(&mut self) -> Result<i64, Failure> {
        let now = sqlx::query_scalar("SELECT extract(epoch FROM now())::int8");
        Ok(now.fetch_one(&mut self.owner).await?)
    }

    async fn publish(
        &mut self,
        who: &Account,
        asset: &str,
        n: usize,
        before: Option<&Made>,
        made: &Made,
    ) -> Outcome {
        let mut coverage = whole_coverage();
        let said = coverage.as_object_mut().ok_or("an object")?;
        said.insert("complete".to_owned(), made.whole.into());
        said.insert("eligible".to_owned(), 10.into());
        said.insert("read".to_owned(), if made.whole { 10 } else { 7 }.into());
        said.insert("change".to_owned(), change(before, made));
        if made.dated {
            let days = SLA.map(|(severity, days)| (severity.to_owned(), days.into()));
            let mut sla = serde_json::Map::from_iter(days);
            sla.insert("source".to_owned(), "default".into());
            said.insert("sla".to_owned(), sla.into());
        }
        let (ids, rest): (Vec<&String>, Vec<(&str, &str)>) =
            made.found.iter().map(|(id, of)| (id, *of)).unzip();
        let (severities, verdicts): (Vec<&str>, Vec<&str>) = rest.into_iter().unzip();
        sqlx::query(
            "WITH s AS (
               INSERT INTO nv_code_scans(scan_id, workspace_id, asset_id, authority_id, authority_epoch, requested_by, idempotency_key, commit_sha, engine,
                                         engine_version, ruleset, ruleset_digest, state, reason, stage, attempts, max_attempts, budget_files, budget_bytes, budget_seconds,
                                         requested_at, started_at, claimed_at, finished_at, coverage, finding_count)
               SELECT gen_random_uuid(), g.workspace_id, g.asset_id, g.authority_id, g.epoch, $2::uuid, 'posture-' || $3 || '-' || left($1, 8), $4, 'uranus',
                      '3.0.0', 'test', $5, 'succeeded', 'published', 'finished', 1, 3, 10, 1000, 60, to_timestamp($6 - $11), to_timestamp($6), to_timestamp($6),
                      to_timestamp($6), $7::jsonb, cardinality($8::text[])
                 FROM nv_asset_grants g WHERE g.asset_id = $1::uuid AND g.state = 'verified' RETURNING *)
             INSERT INTO nv_code_scan_findings(scan_id, workspace_id, finding_id, asset_id, commit_sha, engine_version, ruleset, rule_id, category, severity, verdict,
                                               title, why, fix, path, line)
             SELECT s.scan_id, s.workspace_id, f.id, s.asset_id, s.commit_sha, s.engine_version, s.ruleset, 'SEC-001', 'security', f.severity, f.verdict, 'Synthetic', '', '', 'a.js', 1
               FROM s, unnest($8::text[], $9::text[], $10::text[]) AS f(id, severity, verdict)",
        )
        .bind(asset)
        .bind(&who.principal)
        .bind(i32::try_from(n)?)
        .bind(format!("{n:040x}"))
        .bind(format!("{:064x}", made.rules))
        .bind(made.at)
        .bind(coverage.to_string())
        .bind(ids)
        .bind(severities)
        .bind(verdicts)
        .bind(made.took)
        .execute(&mut self.owner)
        .await?;
        Ok(())
    }

    /// Makes something else of what the test world holds, as its owner.
    async fn set(&mut self, statement: String) -> Outcome {
        sqlx::raw_sql(sqlx::AssertSqlSafe(statement))
            .execute(&mut self.owner)
            .await?;
        Ok(())
    }

    /// A repository followed for ten days, last asked about five minutes ago, and then as `set` says.
    async fn follow(&mut self, who: &Account, asset: &str, set: &str) -> Result<String, Failure> {
        let made = sqlx::query_scalar(
            "INSERT INTO nv_asset_watches(watch_id, workspace_id, asset_id, approved_by, on_push, approved_at, expires_at, settled_at)
             VALUES (gen_random_uuid(), $1::uuid, $2::uuid, $3::uuid, true, now() - interval '10 days', now() + interval '80 days', now() - interval '5 minutes')
             RETURNING watch_id::text",
        );
        let made = made.bind(&who.workspace).bind(asset).bind(&who.principal);
        let watch: String = made.fetch_one(&mut self.owner).await?;
        self.set(format!(
            "UPDATE nv_asset_watches SET {set} WHERE watch_id = '{watch}'"
        ))
        .await?;
        Ok(watch)
    }

    async fn publish_all(&mut self, who: &Account, asset: &str, history: &[Made]) -> Outcome {
        for (n, made) in history.iter().enumerate() {
            let before = n.checked_sub(1).and_then(|n| history.get(n));
            self.publish(who, asset, n, before, made).await?;
        }
        Ok(())
    }

    async fn asked(
        &self,
        who: &Account,
        asset: Option<&str>,
        days: i32,
    ) -> Result<Result<Posture, Refused>, Failure> {
        let read = self
            .store
            .posture(&who.principal, &who.workspace, asset, days);
        read.await.map_err(fail)
    }

    async fn of(&self, who: &Account, days: i32) -> Result<Posture, Failure> {
        self.asked(who, None, days).await?.map_err(fail)
    }

    async fn decide(
        &self,
        who: &Account,
        asset: &str,
        finding: &str,
        disposition: &str,
        until: Option<&str>,
    ) -> Outcome {
        let decide = Decide {
            asset_id: asset,
            finding_id: finding,
            disposition,
            reason: "Synthetic.",
            expires_at: until,
            idempotency_key: &format!("posture-{finding}-{disposition}"),
        };
        let done = self
            .store
            .decide_finding(&who.principal, &who.workspace, decide, CORRELATION);
        done.await.map_err(fail)?.map_err(fail)?;
        Ok(())
    }

    /// The day so many days from now, as a decision names it.
    async fn until(&mut self, days: i32) -> Result<String, Failure> {
        let day = sqlx::query_scalar(
            "SELECT to_char((now() AT TIME ZONE 'UTC')::date + $1, 'YYYY-MM-DD')",
        );
        Ok(day.bind(days).fetch_one(&mut self.owner).await?)
    }
}

/// `severity how` with the number of times, as the definitions have it: over
/// every result since `from` that can be compared with the one before.
fn moved(histories: &[Vec<Made>], from: i64) -> BTreeMap<String, i64> {
    let mut told = BTreeMap::new();
    for history in histories {
        for (at, now) in history.iter().enumerate().skip(1) {
            let earlier = history.get(..at - 1).unwrap_or_default();
            let Some(before) = history.get(at - 1).filter(|before| {
                now.at >= from && before.whole && now.whole && before.rules == now.rules
            }) else {
                continue;
            };
            let mut count = |severity: &str, how: &str| {
                *told.entry(format!("{severity} {how}")).or_insert(0) += 1;
            };
            let only = |of: &Found, from: &Found| -> Vec<(String, &'static str)> {
                let of = of.iter().filter(|(id, _)| !from.contains_key(*id));
                of.map(|(id, (severity, _))| (id.clone(), *severity))
                    .collect()
            };
            for (id, severity) in only(&now.found, &before.found) {
                let known = earlier.iter().any(|one| one.found.contains_key(&id));
                count(severity, if known { "back" } else { "new" });
            }
            for (_, severity) in only(&before.found, &now.found) {
                count(severity, "gone");
            }
        }
    }
    told
}

fn told(posture: &Posture) -> BTreeMap<String, i64> {
    let moved = posture.changes.moved.iter();
    moved
        .map(|one| (format!("{} {}", one.severity, one.how), one.count))
        .collect()
}

/// `severity verdict` with how many are open and how many are held aside.
fn open(posture: &Posture, asset: &str) -> BTreeMap<String, (i64, i64)> {
    let of = posture.open.iter().filter(|one| one.asset_id == asset);
    of.map(|one| {
        (
            format!("{} {}", one.severity, one.verdict),
            (one.open, one.decided),
        )
    })
    .collect()
}

/// Past due, near it, and with no day known, of a severity: as the Findings
/// page works each out from when a finding was first seen.
type Due = BTreeMap<String, [i64; 3]>;

fn due(posture: &Posture, asset: &str) -> Due {
    let mut told = Due::new();
    for one in posture.open.iter().filter(|one| one.asset_id == asset) {
        let more = [one.overdue, one.soon, one.undated];
        let sum = told.entry(one.severity.clone()).or_default();
        for (sum, more) in sum.iter_mut().zip(more) {
            *sum += more;
        }
    }
    told
}

fn due_of(history: &[Made], now: i64) -> Due {
    let mut told = Due::new();
    let Some(latest) = history.last() else {
        return told;
    };
    for (id, (severity, _)) in &latest.found {
        let had = history.iter().filter(|one| one.found.contains_key(id));
        let first = had.map(|one| one.at).min().unwrap_or(now);
        let days = SLA.iter().find(|(of, _)| of == severity);
        let days = days.map_or(0, |(_, days)| *days);
        let near = (days + 3).div_euclid(4).clamp(1, 7);
        let left = first + days * DAY - now;
        let of = told.entry((*severity).to_owned()).or_default();
        let [overdue, soon, undated] = of;
        if !latest.dated {
            *undated += 1;
        } else if left < 0 {
            *overdue += 1;
        } else if left <= near * DAY {
            *soon += 1;
        }
    }
    told
}

fn counts<const N: usize>(rows: [(&str, (i64, i64)); N]) -> BTreeMap<String, (i64, i64)> {
    rows.into_iter()
        .map(|(key, of)| (key.to_owned(), of))
        .collect()
}

fn times<const N: usize>(rows: [(&str, i64); N]) -> BTreeMap<String, i64> {
    rows.into_iter()
        .map(|(key, of)| (key.to_owned(), of))
        .collect()
}

/// Every repository that any figure names.
fn named(posture: &Posture) -> BTreeSet<String> {
    let first = posture.first.iter().map(|one| &one.asset_id);
    let relied = posture.assurance.iter().map(|one| &one.asset_id);
    let open = posture.open.iter().map(|one| &one.asset_id);
    let assets = posture.assets.iter().map(|one| &one.asset_id);
    first
        .chain(relied)
        .chain(open)
        .chain(assets)
        .cloned()
        .collect()
}

/// Repositories in every state there is, and what each figure says of them.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn every_state_is_counted_once_and_as_what_it_is() -> Outcome {
    let mut world = World::new().await?;
    let (alice, hers) = world.owner_of(7, 5).await?;
    let (bob, his) = world.owner_of(8, 1).await?;
    let [whole, part, clean, given_up, never] = hers.as_slice() else {
        return Err("five repositories".into());
    };
    let other = his.first().ok_or("one repository")?;

    // Nothing was scanned: there is no figure, and no nought that says something is well.
    let empty = world.of(&alice, 30).await?;
    assert_eq!(
        (
            empty.open.len(),
            empty.changes.days.len(),
            empty.first.len()
        ),
        (0, 0, 0)
    );
    assert_eq!(empty.assets.len(), 5);
    let unread =
        |one: &nv_authority_pg::findings::Assessed| one.selected && one.latest_succeeded.is_none();
    assert!(empty.assets.iter().all(unread));
    assert_eq!((empty.advisories.feed, empty.advisories.begun), (None, 0));
    assert_eq!(
        (empty.contract, empty.days, empty.asset_id),
        ("nv.posture/1", 30, None)
    );

    let now = world.clock().await?;
    let at = |days: i64| now - days * DAY - 60;
    let made = |days: i64, whole: bool, rows: &[(&str, &'static str, &'static str)]| Made {
        at: at(days),
        took: 60,
        whole,
        rules: 1,
        dated: true,
        found: found(rows),
    };
    let a = ("a", "critical", "confirmed");
    let b = ("b", "serious", "needs-validation");
    let c = ("c", "serious", "confirmed");
    let of_whole = [
        made(40, true, &[a, b]),
        made(20, true, &[b]),
        made(3, true, &[a, b, c]),
    ];
    world.publish_all(&alice, whole, &of_whole).await?;
    let of_part = [made(12, true, &[a]), made(2, false, &[c])];
    world.publish_all(&alice, part, &of_part).await?;
    world
        .publish_all(&alice, clean, &[made(1, true, &[])])
        .await?;
    let of_given_up = [made(5, true, &[a]), made(4, true, &[a, b])];
    world.publish_all(&alice, given_up, &of_given_up).await?;
    let of_other = [made(6, true, &[a]), made(5, true, &[a, b, c])];
    world.publish_all(&bob, other, &of_other).await?;
    let (p, w) = (&alice.principal, &alice.workspace);
    let deselected = world.store.deselect(p, w, given_up, CORRELATION).await;
    deselected.map_err(fail)?.map_err(fail)?;
    world
        .decide(&alice, whole, "b", "false_positive", None)
        .await?;

    let month = world.of(&alice, 30).await?;
    assert_eq!(
        open(&month, whole),
        counts([
            ("critical confirmed", (1, 0)),
            ("serious confirmed", (1, 0)),
            ("serious needs-validation", (0, 1))
        ])
    );
    assert_eq!(
        open(&month, part),
        counts([("serious confirmed", (1, 0))]),
        "of the latest result, though it read a part"
    );
    assert_eq!(open(&month, clean), counts([]));
    assert_eq!(open(&month, given_up), counts([]), "in no figure");
    // 20 days ago `a` was gone, and three days ago it was back with `c`, which is new. The rest is a first result, or cannot be compared.
    assert_eq!(
        told(&month),
        times([
            ("critical back", 1),
            ("critical gone", 1),
            ("serious new", 1)
        ])
    );
    let days = month.changes.days.iter();
    let days: Vec<[i64; 4]> = days
        .map(|day| [day.results, day.compared, day.added, day.gone])
        .collect();
    assert_eq!(
        days,
        [
            [1, 1, 0, 1],
            [1, 0, 0, 0],
            [1, 1, 2, 0],
            [1, 0, 0, 0],
            [1, 0, 0, 0]
        ]
    );
    assert_eq!((month.changes.first, month.changes.not_compared), (2, 1));
    assert_eq!(month.changes.left_out, 1, "one was scanned and given up");
    let decided = |posture: &Posture| -> Vec<(String, i64)> {
        let said = posture.changes.decided.iter();
        said.map(|one| (one.what.clone(), one.count)).collect()
    };
    assert_eq!(decided(&month), [("false_positive".to_owned(), 1)]);
    let week = world.of(&alice, 7).await?;
    assert_eq!(
        told(&week),
        times([("critical back", 1), ("serious new", 1)]),
        "back still, since it was there before these days"
    );
    assert_eq!(
        open(&week, whole),
        open(&month, whole),
        "what is open does not go by the days"
    );
    let quarter = world.of(&alice, 90).await?;
    assert_eq!(quarter.changes.first, 3);

    // What to look at first: what is open, the gravest and surest before the rest, and since when.
    let first = month.first.iter();
    let first: Vec<(&String, &str)> = first
        .map(|one| (&one.asset_id, one.finding_id.as_str()))
        .collect();
    assert_eq!(first, [(whole, "a"), (whole, "c"), (part, "c")]);
    let of_a = month.first.first().ok_or("the first of them")?;
    let since = day_number(of_a.first_seen.get(..10).ok_or("a day")?)?;
    assert_eq!(
        (since, of_a.path.as_deref(), of_a.line),
        (at(40) / DAY, Some("a.js"), Some(1))
    );

    // One repository, one of another workspace, and another's workspace.
    let one = world.asked(&alice, Some(whole), 30).await?.map_err(fail)?;
    assert_eq!(one.asset_id.as_ref(), Some(whole));
    assert_eq!(named(&one), BTreeSet::from([whole.clone()]));
    assert_eq!(
        (open(&one, whole), told(&one)),
        (open(&month, whole), told(&month))
    );
    assert_eq!(one.changes.left_out, 0);
    let none = world.asked(&alice, Some(never), 30).await?.map_err(fail)?;
    assert_eq!((none.open.len(), none.first.len()), (0, 0));
    let gone = world.asked(&alice, Some(given_up), 30).await?;
    let gone = gone.map_err(fail)?;
    assert_eq!((gone.changes.days.len(), gone.changes.left_out), (0, 1));
    for (who, asset) in [(&alice, other), (&bob, whole)] {
        let foreign = world.asked(who, Some(asset), 30).await?;
        assert_eq!(foreign.err(), Some(Refused::Unknown));
    }
    let theirs = world.store.posture(&bob.principal, w, None, 30).await;
    assert_eq!(theirs.map_err(fail)?.err(), Some(Refused::NotOwner));
    assert_eq!(
        named(&world.of(&bob, 90).await?),
        BTreeSet::from([other.clone()]),
        "nothing of another workspace is in any figure"
    );
    assert!(!named(&quarter).contains(other));

    // Results that are silent of what the repository waives say of nothing that it came or went.
    let waived = "UPDATE nv_code_scans SET coverage = CASE WHEN $1 THEN coverage - 'waived' ELSE coverage || '{\"waived\": \"listed\"}' END WHERE state = 'succeeded'";
    for (silent, compared) in [(true, 0), (false, 2)] {
        let change = sqlx::query(waived).bind(silent);
        change.execute(&mut world.owner).await?;
        let told_now = world.of(&alice, 30).await?;
        let days = told_now.changes.days.iter();
        assert_eq!(days.map(|day| day.compared).sum::<i64>(), compared);
        assert_eq!(told(&told_now).is_empty(), silent);
    }

    // An accepted risk that lapsed is open again.
    let until = world.until(2).await?;
    world
        .decide(&alice, whole, "c", "accepted_risk", Some(&until))
        .await?;
    let accepted = open(&world.of(&alice, 7).await?, whole);
    assert_eq!(accepted.get("serious confirmed"), Some(&(0, 1)));
    sqlx::query(
        "UPDATE nv_code_finding_decisions SET decided_at = now() - interval '9 days', expires_at = now() - interval '1 minute'
          WHERE disposition = 'accepted_risk'",
    )
    .execute(&mut world.owner)
    .await?;
    let lapsed = world.of(&alice, 7).await?;
    assert_eq!(open(&lapsed, whole).get("serious confirmed"), Some(&(1, 0)));
    assert_eq!(
        decided(&lapsed),
        [("false_positive".to_owned(), 1)],
        "and that was decided before these days"
    );
    world.end().await
}

/// Histories made by chance from a fixed seed: whatever they are, each figure
/// is what its definition says of them, over each number of days.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn whatever_the_history_the_figures_are_their_definitions() -> Outcome {
    const KINDS: [(&str, &str); 3] = [
        ("critical", "confirmed"),
        ("serious", "needs-validation"),
        ("warning", "confirmed"),
    ];
    let mut world = World::new().await?;
    let (alice, hers) = world.owner_of(7, 6).await?;
    let mut seed = 7_u64;
    let mut chance = |of: u64| {
        seed = seed
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        (seed >> 33) % of
    };
    let now = world.clock().await?;
    let mut histories = Vec::new();
    for asset in &hers {
        // Never at the hour that it is now, so that no day to act ends in this moment.
        let mut at = now - 100 * DAY + 1_800;
        let dated = chance(4) > 0;
        let mut history = Vec::new();
        for _ in 0..14 {
            at += i64::try_from(1 + chance(14 * 24))? * 3_600;
            if at >= now {
                break;
            }
            let (whole, rules) = (chance(6) > 0, u32::from(chance(8) == 0));
            let found = (0..9_usize).zip(KINDS.iter().cycle());
            let found = found
                .filter(|_| chance(3) > 0)
                .map(|(n, kind)| (format!("f{n}"), *kind))
                .collect();
            history.push(Made {
                at,
                took: i64::try_from(1 + chance(900))?,
                whole,
                rules,
                dated,
                found,
            });
        }
        world.publish_all(&alice, asset, &history).await?;
        histories.push(history);
    }
    assert!(histories.iter().map(Vec::len).sum::<usize>() > 40);

    for days in WINDOWS {
        let posture = world.of(&alice, days).await?;
        let from = day_number(&posture.from)?;
        let today = day_number(posture.as_of.get(..10).ok_or("a day")?)?;
        assert_eq!(today - from, i64::from(days) - 1, "today is one of them");
        assert_eq!(told(&posture), moved(&histories, from * DAY), "{days} days");
        assert!(!posture.changes.moved_truncated);
        let mut expected = BTreeMap::<i64, [i64; 4]>::new();
        for history in &histories {
            for (n, one) in history.iter().enumerate() {
                if one.at / DAY < from {
                    continue;
                }
                let kept = change(n.checked_sub(1).and_then(|n| history.get(n)), one);
                let alike = kept.get("alike") == Some(&true.into());
                let number = |key: &str| {
                    let number = kept.get(key).and_then(Value::as_i64);
                    number.filter(|_| alike).unwrap_or(0)
                };
                let more = [1, i64::from(alike), number("added"), number("gone")];
                let day = expected.entry(one.at / DAY).or_default();
                for (sum, more) in day.iter_mut().zip(more) {
                    *sum += more;
                }
            }
        }
        let mut said = BTreeMap::new();
        for day in &posture.changes.days {
            let counted = [day.results, day.compared, day.added, day.gone];
            said.insert(day_number(&day.day)?, counted);
        }
        assert_eq!(said, expected, "{days} days");
        let every = histories.iter().flatten();
        let mut took: Vec<i64> = every
            .filter(|one| one.at / DAY >= from)
            .map(|one| one.took)
            .collect();
        took.sort_unstable();
        // The first that so many of a hundred are not slower than.
        let within = |of: usize| took.get((took.len() * of).div_ceil(100).saturating_sub(1));
        let scans = &posture.scans;
        assert_eq!(
            (
                usize::try_from(scans.succeeded)?,
                scans.p50_seconds.as_ref(),
                scans.p95_seconds.as_ref()
            ),
            (took.len(), within(50), within(95))
        );
        // The days and the kinds of change are one count, taken apart in two ways.
        let of = |how: &[&str]| -> i64 {
            let moved = posture.changes.moved.iter();
            let moved = moved.filter(|one| how.contains(&one.how.as_str()));
            moved.map(|one| one.count).sum()
        };
        let (added, gone) = said
            .values()
            .fold((0, 0), |(added, gone), day| (added + day[2], gone + day[3]));
        assert_eq!((of(&["new", "back"]), of(&["gone"])), (added, gone));
        for (asset, history) in hers.iter().zip(&histories) {
            let mut latest = BTreeMap::new();
            for (severity, verdict) in history.last().iter().flat_map(|made| made.found.values()) {
                latest
                    .entry(format!("{severity} {verdict}"))
                    .or_insert((0, 0))
                    .0 += 1;
            }
            assert_eq!(open(&posture, asset), latest);
            assert_eq!(
                due(&posture, asset),
                due_of(history, now),
                "past due, near it, or undated"
            );
        }
        assert!(posture.first.len() <= usize::try_from(MAX_FIRST)?);
        assert!(posture.first.iter().all(|one| one.severity == "critical"));
    }
    world.end().await
}

/// Each repository is followed by the approval that stands, or else by the
/// last there was, and a scan is counted as what it is.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn what_is_followed_and_what_became_of_the_scans() -> Outcome {
    let mut world = World::new().await?;
    let (alice, hers) = world.owner_of(7, 8).await?;
    let (bob, his) = world.owner_of(8, 1).await?;
    let [asked, failing, asking, paused, again, expired, ended, never] = hers.as_slice() else {
        return Err("eight repositories".into());
    };
    let empty = world.of(&alice, 7).await?;
    assert_eq!(empty.followed, Followed::default());
    let nothing = Scans {
        queued: 0,
        running: 0,
        succeeded: 0,
        failed: 0,
        stopped: 0,
        p50_seconds: None,
        p95_seconds: None,
    };
    assert_eq!(empty.scans, nothing, "no time is said of no scan");

    let told_of = world.follow(&alice, asked, "failures = 0").await?;
    world.follow(&alice, failing, "failures = 2").await?;
    // One that is being asked about counts as failed until it is answered, and has not said so.
    let under_way = "failures = 1, look_digest = repeat('a', 64), look_until = now() + interval '1 minute', settled_at = now() - interval '3 hours'";
    let held = world.follow(&alice, asking, under_way).await?;
    let waits = world
        .follow(&alice, paused, "paused_at = now(), failures = 1")
        .await?;
    // Ended after the one that stands was approved, which stands all the same.
    world
        .follow(
            &alice,
            again,
            "ended_at = now(), ended_reason = 'owner', approved_at = now() - interval '1 day'",
        )
        .await?;
    world.follow(&alice, again, "failures = 0").await?;
    world
        .follow(
            &alice,
            expired,
            "approved_at = now() - interval '91 days', expires_at = now() - interval '1 day'",
        )
        .await?;
    world
        .follow(
            &alice,
            ended,
            "ended_at = now(), ended_reason = 'access_ended'",
        )
        .await?;
    let theirs = his.first().ok_or("one repository")?;
    let bobs = world.follow(&bob, theirs, "failures = 1").await?;
    for (watch, state) in [
        (&told_of, "'pending', NULL, NULL"),
        (&told_of, "'pending', NULL, NULL"),
        (&told_of, "'settled', 'unchanged', now()"),
        (&waits, "'pending', NULL, NULL"),
        (&bobs, "'pending', NULL, NULL"),
    ] {
        world
            .set(format!(
                "INSERT INTO nv_asset_events(event_id, version, workspace_id, asset_id, watch_id, authority_id, authority_epoch, issuer_id, source, kind,
                                             branch, state, outcome, settled_at)
                 SELECT gen_random_uuid(), 1, w.workspace_id, w.asset_id, w.watch_id, gen_random_uuid(), 1, (SELECT issuer_id FROM nv_asset_issuers LIMIT 1),
                        'look', 'branch_moved', 'main', {state} FROM nv_asset_watches w WHERE w.watch_id = '{watch}'"
            ))
            .await?;
    }
    let looked = "SELECT to_char(settled_at AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS\"Z\"') FROM nv_asset_watches WHERE watch_id = $1::uuid";
    let looked: String = sqlx::query_scalar(looked)
        .bind(&held)
        .fetch_one(&mut world.owner)
        .await?;
    let followed = world.of(&alice, 7).await?.followed;
    let why: Vec<(&str, i64)> = followed
        .ended
        .iter()
        .map(|one| (one.what.as_str(), one.count))
        .collect();
    assert_eq!(why, [("access_ended", 1), ("expired", 1)]);
    assert_eq!(
        (
            followed.active,
            followed.paused,
            followed.failing,
            followed.pending
        ),
        (4, 1, 1, 2)
    );
    assert_eq!(followed.looked_at, Some(looked), "the longest ago of them");
    world
        .set(format!("UPDATE nv_asset_watches SET settled_at = NULL, look_digest = NULL, look_until = NULL WHERE watch_id = '{held}'"))
        .await?;
    let followed = world.of(&alice, 7).await?.followed;
    assert_eq!(followed.looked_at, None, "one of them never was");
    let one = world.asked(&alice, Some(never), 7).await?.map_err(fail)?;
    assert_eq!(one.followed, Followed::default());

    // A scan of each kind, all from two days ago, and one of ten days ago.
    let now = world.clock().await?;
    let made = |days: i64, took: i64| Made {
        at: now - days * DAY,
        took,
        whole: true,
        rules: 1,
        dated: true,
        found: Found::new(),
    };
    for (n, asset) in hers.iter().enumerate() {
        let took = i64::try_from(n)? * 10 + 5;
        world
            .publish(&alice, asset, n, None, &made(2, took))
            .await?;
    }
    world
        .publish(&alice, asked, 9, None, &made(10, 4_000))
        .await?;
    world
        .publish(&bob, theirs, 0, None, &made(2, 9_000))
        .await?;
    let unread = "coverage = NULL, finding_count = NULL";
    for (asset, state) in [
        (
            asked,
            "state = 'queued', stage = 'queued', finished_at = NULL, started_at = NULL, claimed_at = NULL",
        ),
        (
            failing,
            "state = 'running', stage = 'reading', finished_at = NULL, lease_owner = 'w', lease_digest = repeat('b', 64), lease_expires_at = now()",
        ),
        (asking, "state = 'failed'"),
        (paused, "state = 'cancelled'"),
        (again, "state = 'fenced'"),
    ] {
        world
            .set(format!("UPDATE nv_code_scans SET {state}, {unread} WHERE asset_id = '{asset}' AND finished_at > now() - interval '3 days'"))
            .await?;
    }
    let counted = Scans {
        queued: 1,
        running: 1,
        succeeded: 3,
        failed: 1,
        stopped: 2,
        p50_seconds: Some(65),
        p95_seconds: Some(75),
    };
    assert_eq!(world.of(&alice, 7).await?.scans, counted);
    let month = world.of(&alice, 30).await?.scans;
    assert_eq!((month.succeeded, month.p95_seconds), (4, Some(4_000)));
    world.end().await
}

/// What advisories say is counted once for each repository, and a change of
/// the feed alone changes it.
/// What a comparison costs goes by the findings it reads, so those are
/// bounded: the latest results are looked at, and it is said that there were
/// more.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn what_is_looked_at_is_bounded_and_said_to_be() -> Outcome {
    let mut world = World::new().await?;
    let (alice, hers) = world.owner_of(7, 1).await?;
    let asset = hers.first().ok_or("a repository")?;
    let now = world.clock().await?;
    let made = |days: i64, ids: &[&str]| Made {
        at: now - days * DAY,
        took: 60,
        whole: true,
        rules: 0,
        dated: true,
        found: ids
            .iter()
            .map(|id| ((*id).to_owned(), ("warning", "confirmed")))
            .collect(),
    };
    let history = [
        made(5, &["a"]),
        made(4, &["a", "b"]),
        made(3, &["a"]),
        made(2, &["a", "c"]),
    ];
    world.publish_all(&alice, asset, &history).await?;
    let whole = world.of(&alice, 30).await?;
    assert_eq!(
        told(&whole),
        times([("warning gone", 1), ("warning new", 2)])
    );
    assert!(!whole.changes.moved_truncated);
    // The latest alone holds more than are looked at: it is looked at all the same, and nothing before it is.
    world
        .set(format!(
            "UPDATE nv_code_scans SET finding_count = {} WHERE finished_at = (SELECT max(finished_at) FROM nv_code_scans)",
            MAX_COMPARED + 1
        ))
        .await?;
    let part = world.of(&alice, 30).await?;
    assert_eq!(told(&part), times([("warning new", 1)]));
    assert!(part.changes.moved_truncated);
    // How many there were is told all the same: that is kept beside each result.
    assert_eq!(part.changes.days, whole.changes.days);
    // As many as may be, and not one more.
    world
        .set(format!(
            "UPDATE nv_code_scans SET finding_count = {} WHERE finished_at = (SELECT max(finished_at) FROM nv_code_scans)",
            MAX_COMPARED - 1
        ))
        .await?;
    let more = world.of(&alice, 30).await?;
    assert_eq!(
        told(&more),
        times([("warning gone", 1), ("warning new", 1)])
    );
    assert!(more.changes.moved_truncated);
    world.end().await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_advisory_moves_the_figures_and_the_code_does_not() -> Outcome {
    let mut world = World::new().await?;
    let (alice, hers) = world.owner_of(7, 2).await?;
    let (bob, his) = world.owner_of(8, 1).await?;
    let states = [
        ("lodash", "4.17.20", "lock"),
        ("left-pad", "1.0.0", "range"),
    ];
    for asset in &hers {
        world.scan(&alice, asset, 1, true, &states).await?;
    }
    for asset in &his {
        world.scan(&bob, asset, 1, true, &states).await?;
    }
    let every: Vec<&String> = hers.iter().chain(&his).collect();
    let take = async |world: &World, n: u32, records: &[Value]| -> Outcome {
        let advisories = records.iter();
        let advisories = advisories
            .map(|record| Some((Advisory::read(record)?, record.to_string())))
            .collect::<Option<_>>();
        let feed = Feed {
            name: "Synthetic feed".to_owned(),
            as_of: day(n),
            digest: format!("{n:064x}"),
            advisories: advisories.ok_or("every record is an advisory")?,
            provenance: None,
        };
        world.store.take_feed(feed).await.map_err(fail)?;
        for asset in &every {
            world.store.judge(asset, CORRELATION).await.map_err(fail)?;
        }
        Ok(())
    };
    let count = |affected: i64, possible: i64| AdvisoryCount {
        severity: Some("high".to_owned()),
        affected,
        possible,
    };

    let mut lodash = advisory("GHSA-1odash", 1, "lodash", "0", "4.17.21");
    let pad = advisory("GHSA-1eft", 1, "left-pad", "0", "1.3.0");
    take(&world, 2, &[lodash.clone(), pad]).await?;
    let named = world.of(&alice, 7).await?.advisories;
    assert_eq!(
        named.open,
        [count(1, 1)],
        "each once for the two repositories it names, and apart where a range alone names the version"
    );
    assert_eq!((named.begun, named.ended.len()), (2, 0));
    assert_eq!(named.feed.and_then(|feed| feed.as_of), Some(day(2)));

    // The same advisory in other words: nothing began. Withdrawn: it ended.
    let said = lodash.as_object_mut().ok_or("an object")?;
    said.insert("modified".to_owned(), day(3).into());
    said.insert("summary".to_owned(), "Synthetic: in other words".into());
    take(&world, 3, &[lodash.clone()]).await?;
    assert_eq!(world.of(&alice, 7).await?.advisories.begun, 2);
    let said = lodash.as_object_mut().ok_or("an object")?;
    said.insert("modified".to_owned(), day(4).into());
    said.insert("withdrawn".to_owned(), day(4).into());
    take(&world, 4, &[lodash]).await?;
    let after = world.of(&alice, 7).await?;
    assert_eq!(after.advisories.open, [count(0, 1)]);
    let ended = after.advisories.ended.iter();
    let ended: Vec<(&str, i64)> = ended.map(|one| (one.what.as_str(), one.count)).collect();
    assert_eq!(ended, [("withdrawn", 1)]);
    let still = |day: &nv_authority_pg::posture::Day| (day.added, day.gone) == (0, 0);
    assert!(after.changes.days.iter().all(still), "no result changed");

    // Of each repository's claims every one is counted, and once.
    for asset in &hers {
        world.store.review(asset, CORRELATION).await.map_err(fail)?;
    }
    let posture = world.of(&alice, 7).await?;
    let (p, w) = (&alice.principal, &alice.workspace);
    let claims = world.store.assurance(p, w, None).await;
    let claims = claims.map_err(fail)?.map_err(fail)?;
    assert_eq!(posture.assurance.len(), 2);
    for (counted, whole) in posture.assurance.iter().zip(&claims.assets) {
        let newest = whole.claims.iter().filter(|one| one.replaced_by.is_none());
        let newest = i64::try_from(newest.count())?;
        let sum =
            counted.holds + counted.failed + counted.again + counted.unasked + counted.unknown;
        assert_eq!((&counted.asset_id, sum), (&whole.asset_id, newest));
        assert!(newest > 0);
    }
    world.end().await
}

/// Findings a little before and a little after each comes near its day, one
/// past it, those that have no day, and which of them is looked at first.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn what_is_near_its_day_has_none_or_comes_first() -> Outcome {
    let mut world = World::new().await?;
    let (alice, hers) = world.owner_of(7, 3).await?;
    let [dated, undated, sure] = hers.as_slice() else {
        return Err("three repositories".into());
    };
    let now = world.clock().await?;
    let guess = "needs-validation";
    // Of 7 days the last 2 are near, and of 30 and 90 the last 7: each pair is half a day before that and half a day after.
    let seen = [
        (83 * 24 + 12, ("w-near", "warning", guess)),
        (82 * 24 + 12, ("w-far", "warning", guess)),
        (30 * 24 + 12, ("s-late", "serious", guess)),
        (23 * 24 + 12, ("s-near", "serious", guess)),
        (22 * 24 + 12, ("s-far", "serious", guess)),
        (5 * 24 + 12, ("c-near", "critical", guess)),
        (5 * 24 + 11, ("c-aside", "critical", guess)),
        (4 * 24 + 12, ("c-far", "critical", guess)),
    ];
    let made = |hours: i64, dated: bool, rows: &[(&str, &'static str, &'static str)]| Made {
        at: now - hours * 3_600,
        took: 60,
        whole: true,
        rules: 1,
        dated,
        found: found(rows),
    };
    let every: Vec<_> = seen.iter().map(|(_, row)| *row).collect();
    let history: Vec<Made> = seen
        .iter()
        .enumerate()
        .map(|(n, (hours, _))| made(*hours, true, every.get(..=n).unwrap_or_default()))
        .collect();
    world.publish_all(&alice, dated, &history).await?;
    let of_undated = [("u", "serious", guess), ("v", "serious", guess)];
    let of_undated = [made(100, false, &of_undated)];
    world.publish_all(&alice, undated, &of_undated).await?;
    let of_sure = [made(1, true, &[("z", "critical", "confirmed")])];
    world.publish_all(&alice, sure, &of_sure).await?;
    for (asset, finding) in [(dated, "c-aside"), (undated, "v")] {
        world
            .decide(&alice, asset, finding, "false_positive", None)
            .await?;
    }
    let posture = world.of(&alice, 30).await?;
    let of = |rows: &[(&str, [i64; 3])]| -> Due {
        let rows = rows.iter();
        rows.map(|(severity, of)| ((*severity).to_owned(), *of))
            .collect()
    };
    assert_eq!(
        due(&posture, dated),
        of(&[
            ("critical", [0, 1, 0]),
            ("serious", [1, 1, 0]),
            ("warning", [0, 1, 0])
        ])
    );
    assert_eq!(
        due(&posture, undated),
        of(&[("serious", [0, 0, 1])]),
        "one that a decision holds aside has no day to be known"
    );
    let first = posture.first.iter();
    let first: Vec<&str> = first.map(|one| one.finding_id.as_str()).take(4).collect();
    assert_eq!(
        first,
        ["z", "c-far", "c-near", "s-far"],
        "the surest of the gravest is first, whatever its repository is called"
    );
    world.end().await
}

/// What was claimed of a repository is counted by its newest results alone,
/// and of one that is counted no more not at all.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_earlier_result_is_counted_once_and_of_what_is_counted() -> Outcome {
    let mut world = World::new().await?;
    let (alice, hers) = world.owner_of(7, 3).await?;
    let [kept, removed, given_up] = hers.as_slice() else {
        return Err("three repositories".into());
    };
    let now = world.clock().await?;
    let (p, w) = (&alice.principal, &alice.workspace);
    let rust = json!({ "layer": "installed", "kind": "toolchain", "name": "rust" });
    let part = json!({ "layer": "installed", "kind": "toolchain", "name": "rust", "version": "1", "foundIn": "a synthetic build" });
    let check = |key: &str| {
        json!({
            "key": key, "title": "Synthetic", "scope": "All of it.", "outcome": "pass", "freshDays": 30,
            "engine": { "name": "node", "version": "1", "digest": null }, "restsOn": [rust],
        })
    };
    let record = |observed_at: String| {
        json!({
            "schema": "nebulavisory.qualification/1", "name": "Release gate", "revision": "a".repeat(40), "artifact": format!("sha256:{}", "b".repeat(64)),
            "observedAt": observed_at, "policy": { "id": "release-gate", "version": 1 }, "components": [part], "claims": [check("native.tests"), check("native.lint")],
        })
    };
    // A plane is there that has the rules these scans were made by: without its word none of them stands.
    let (plane, rules) = (
        "00000000-0000-4000-8000-000000000001",
        format!("{:064x}", 1),
    );
    let said = world
        .store
        .rules_in_force(plane, true, "3.0.0", Some(&rules));
    said.await.map_err(fail)?;
    for asset in &hers {
        let result = Made {
            at: now - 7_200,
            took: 60,
            whole: true,
            rules: 1,
            dated: true,
            found: found(&[("w", "warning", "confirmed")]),
        };
        world.publish_all(&alice, asset, &[result]).await?;
        for hours in [5, 3] {
            let record = Record::read(&record(world.ago(hours).await?))?;
            let taken = world.store.take_record(p, w, asset, record, CORRELATION);
            taken.await.map_err(fail)?.map_err(fail)?;
            world.store.review(asset, CORRELATION).await.map_err(fail)?;
        }
    }
    world
        .set(format!(
            "UPDATE nv_asset_repositories SET presence = 'removed' WHERE asset_id = '{removed}'"
        ))
        .await?;
    let deselected = world.store.deselect(p, w, given_up, CORRELATION).await;
    deselected.map_err(fail)?.map_err(fail)?;

    let whole = world.store.assurance(p, w, Some(kept)).await;
    let whole = whole.map_err(fail)?.map_err(fail)?;
    let count = |stated: bool, replaced: bool| {
        let every = whole.assets.iter().flat_map(|one| &one.claims);
        let holds = every.filter(|one| {
            one.replaced_by.is_some() == replaced
                && one.evidence.record.is_some() == stated
                && (replaced || one.state.as_deref() == Some("current") && one.outcome == "pass")
        });
        holds.count()
    };
    let (stated, seen) = (count(true, false), count(false, false));
    assert_eq!(
        (stated, seen > 0, count(true, true)),
        (2, true, 2),
        "two of the record, some of the scan, and two that others took the place of"
    );
    // The page of earlier results is told of all three, and which of them is in the figures.
    let every = world.store.assurance(p, w, None).await;
    let every = every.map_err(fail)?.map_err(fail)?.assets;
    let told: Vec<_> = every
        .iter()
        .map(|one| (&one.asset_id, one.counted))
        .collect();
    assert_eq!((told.len(), told.first()), (3, Some(&(kept, true))));
    assert_eq!(told.iter().filter(|(_, counted)| *counted).count(), 1);
    let posture = world.of(&alice, 30).await?;
    let [relied] = posture.assurance.as_slice() else {
        return Err("the claims of the one repository that is counted".into());
    };
    assert_eq!(&relied.asset_id, kept);
    assert_eq!(
        (relied.stated, relied.holds),
        (2, i64::try_from(stated + seen)?)
    );
    // Asked for alone it is told the same. So it is while a newer record waits to be asked about: those it takes the place
    // of are not marked as that before, and are in no count all the same.
    let alone = world.asked(&alice, Some(kept), 30).await?.map_err(fail)?;
    assert_eq!(alone.assurance, posture.assurance);
    let newer = Record::read(&record(world.ago(1).await?))?;
    let taken = world
        .store
        .take_record(p, w, kept, newer, CORRELATION)
        .await;
    taken.map_err(fail)?.map_err(fail)?;
    let waiting = world.of(&alice, 30).await?;
    let alone = world.asked(&alice, Some(kept), 30).await?.map_err(fail)?;
    assert_eq!(alone.assurance, waiting.assurance);
    let [relied] = alone.assurance.as_slice() else {
        return Err("the claims of the one repository that was asked for".into());
    };
    assert_eq!(
        (relied.asked, relied.holds, relied.unasked),
        (false, 0, i64::try_from(stated + seen)?)
    );
    for asset in [removed, given_up] {
        assert_eq!(open(&posture, asset), counts([]));
        assert!(posture.first.iter().all(|one| one.asset_id != *asset));
    }
    assert_eq!(posture.changes.left_out, 2);
    world.end().await
}

/// An advisory is one, however many versions and repositories it names, from
/// when it first named one until it names none.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_advisory_is_one_however_many_versions_it_names() -> Outcome {
    let mut world = World::new().await?;
    let (alice, hers) = world.owner_of(7, 2).await?;
    let [asset, other] = hers.as_slice() else {
        return Err("two repositories".into());
    };
    let (locked, declared) = (("lodash", "4.17.20", "lock"), ("lodash", "4.0.0", "range"));
    world
        .scan(&alice, asset, 1, true, &[locked, declared])
        .await?;
    let record = advisory("GHSA-1odash", 1, "lodash", "0", "4.17.21");
    let feed = Feed {
        name: "Synthetic feed".to_owned(),
        as_of: day(2),
        digest: format!("{:064x}", 2),
        advisories: vec![(
            Advisory::read(&record).ok_or("an advisory")?,
            record.to_string(),
        )],
        provenance: None,
    };
    world.store.take_feed(feed).await.map_err(fail)?;
    world.store.judge(asset, CORRELATION).await.map_err(fail)?;
    let counted = |posture: Posture| {
        let named = posture.advisories;
        let open: Vec<(i64, i64)> = named
            .open
            .iter()
            .map(|one| (one.affected, one.possible))
            .collect();
        (open, named.begun, named.ended.len())
    };
    assert_eq!(
        counted(world.of(&alice, 7).await?),
        (vec![(1, 0)], 1, 0),
        "affected by one version, whatever the other is"
    );
    // The locked version is gone, and was named long before these days: the other names it still.
    world
        .set("UPDATE nv_asset_advisories SET since = now() - interval '40 days' WHERE version = '4.17.20'".to_owned())
        .await?;
    world.scan(&alice, asset, 3, true, &[declared]).await?;
    world.store.judge(asset, CORRELATION).await.map_err(fail)?;
    assert_eq!(counted(world.of(&alice, 7).await?), (vec![(0, 1)], 0, 0));
    // Another repository has it too, since today: the advisory is the one there was, and is affected where a lockfile has it.
    world.scan(&alice, other, 3, true, &[locked]).await?;
    world.store.judge(other, CORRELATION).await.map_err(fail)?;
    assert_eq!(counted(world.of(&alice, 7).await?), (vec![(1, 0)], 0, 0));
    world.scan(&alice, asset, 4, true, &[]).await?;
    world.store.judge(asset, CORRELATION).await.map_err(fail)?;
    assert_eq!(counted(world.of(&alice, 7).await?), (vec![(1, 0)], 0, 0));
    let alone = world.asked(&alice, Some(asset), 7).await?.map_err(fail)?;
    assert_eq!(counted(alone), (vec![], 0, 1), "of the one alone it ended");
    world.scan(&alice, other, 4, true, &[]).await?;
    world.store.judge(other, CORRELATION).await.map_err(fail)?;
    assert_eq!(counted(world.of(&alice, 7).await?), (vec![], 0, 1));
    // One that only lost its place among those that are kept may name what it did: that is not an end, while more is found
    // there than is kept. Where all that is found is kept, it is not found any more. Withdrawn, it has ended wherever it was.
    world
        .set("UPDATE nv_asset_advisories SET ended_reason = 'not_kept'".to_owned())
        .await?;
    for (found, withdrawn, ended) in [(1, "NULL", 0), (0, "NULL", 1), (1, "now()", 1)] {
        world
            .set(format!(
                "UPDATE nv_asset_advisory_judgements SET found = {found}, kept = 0"
            ))
            .await?;
        world
            .set(format!(
                "UPDATE nv_workspace_advisories SET withdrawn = {withdrawn}"
            ))
            .await?;
        let now = counted(world.of(&alice, 7).await?);
        assert_eq!(now, (vec![], 0, ended), "{found} found, {withdrawn}");
    }
    // Kept again and then gone for good: what it lost its place to before says nothing of that any more.
    world
        .set("UPDATE nv_asset_advisory_judgements SET found = 1, kept = 0".to_owned())
        .await?;
    world
        .set("UPDATE nv_workspace_advisories SET withdrawn = NULL".to_owned())
        .await?;
    world
        .set(
            "INSERT INTO nv_asset_advisories(judgement_id, workspace_id, asset_id, advisory_id, revision, ecosystem, name, version, source, direct, dev, path,
                                             state, uncertain, fixed, brought, scan_id, since, ended_at, ended_reason)
             SELECT gen_random_uuid(), workspace_id, asset_id, advisory_id, revision, ecosystem, name, version, source, direct, dev, path,
                    state, uncertain, fixed, brought, scan_id, clock_timestamp(), clock_timestamp(), 'corrected' FROM nv_asset_advisories"
                .to_owned(),
        )
        .await?;
    assert_eq!(counted(world.of(&alice, 7).await?), (vec![], 0, 1));
    world.end().await
}

/// What a check came to, and whether it can be relied on, are counted apart:
/// one that passed and stands, one that failed, one that could not say, and
/// one that rests on what has changed since.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn each_kind_of_earlier_result_is_counted_as_what_it_is() -> Outcome {
    let mut world = World::new().await?;
    let (alice, hers) = world.owner_of(7, 1).await?;
    let asset = hers.first().ok_or("a repository")?;
    let part = |name: &str, version: &str| json!({ "layer": "installed", "kind": "toolchain", "name": name, "version": version, "foundIn": "a synthetic build" });
    let check = |key: &str, outcome: &str, name: &str| {
        json!({
            "key": key, "title": "Synthetic", "scope": "All of it.", "outcome": outcome, "freshDays": 30,
            "engine": { "name": "node", "version": "1", "digest": null }, "restsOn": [{ "layer": "installed", "kind": "toolchain", "name": name }],
        })
    };
    let record = |observed_at: String, parts: &[Value], checks: &[Value]| {
        json!({
            "schema": "nebulavisory.qualification/1", "name": "Release gate", "revision": "a".repeat(40), "artifact": null,
            "observedAt": observed_at, "policy": { "id": "release-gate", "version": 1 }, "components": parts, "claims": checks,
        })
    };
    let before = record(
        world.ago(5).await?,
        &[part("zlib", "1")],
        &[
            check("changed.since", "pass", "zlib"),
            check("failed.before", "fail", "zlib"),
        ],
    );
    let now = record(
        world.ago(3).await?,
        &[part("zlib", "2"), part("rust", "1")],
        &[
            check("stands", "pass", "rust"),
            check("failed", "fail", "rust"),
            check("unsaid", "unknown", "rust"),
        ],
    );
    for one in [&before, &now] {
        let (p, w) = (&alice.principal, &alice.workspace);
        let taken = world
            .store
            .take_record(p, w, asset, Record::read(one)?, CORRELATION);
        taken.await.map_err(fail)?.map_err(fail)?;
    }
    world.store.review(asset, CORRELATION).await.map_err(fail)?;
    let posture = world.of(&alice, 7).await?;
    let [one] = posture.assurance.as_slice() else {
        return Err("the one repository".into());
    };
    assert_eq!(
        (
            one.holds,
            one.stated,
            one.failed,
            one.again,
            one.unknown,
            one.unasked
        ),
        (1, 1, 1, 2, 1, 0),
        "what failed before something it rests on changed is to be checked again, as what passed is"
    );
    world.end().await
}

/// Of more repositories than are told of, and more results that changed
/// something than are looked at, it is said that there are more.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn what_there_is_more_of_is_said_to_be_a_part() -> Outcome {
    let mut world = World::new().await?;
    let (alice, hers) = world.owner_of(7, 51).await?;
    let now = world.clock().await?;
    let made = |ago: i64, id: String| Made {
        at: now - ago,
        took: 60,
        whole: true,
        rules: 0,
        dated: true,
        found: Found::from([(id, ("warning", "confirmed"))]),
    };
    for asset in &hers {
        let only = [made(40 * DAY, "one".to_owned())];
        world.publish_all(&alice, asset, &only).await?;
    }
    let posture = world.of(&alice, 7).await?;
    assert_eq!(
        (posture.assurance.len(), posture.assurance_truncated),
        (50, true)
    );
    assert!(!posture.changes.moved_truncated);
    // One that is in no figure takes no place among those that are told of, though it may still be read.
    let removed = posture.assurance.first().ok_or("the first by name")?;
    let mut others = hers.iter().filter(|one| **one != removed.asset_id);
    let asset = others.next().ok_or("another repository")?;
    let alone = world.asked(&alice, Some(asset), 7).await?.map_err(fail)?;
    assert_eq!(
        (alone.assurance.len(), alone.assurance_truncated),
        (1, false)
    );
    world
        .set(format!(
            "UPDATE nv_asset_repositories SET presence = 'removed' WHERE asset_id = '{}'",
            removed.asset_id
        ))
        .await?;
    let without = world.of(&alice, 7).await?;
    assert_eq!(
        (without.assurance.len(), without.assurance_truncated),
        (50, false),
        "what is not told of is in no figure, so the figures are whole"
    );
    let mut left = without.assurance.iter();
    assert!(left.all(|one| one.asset_id != removed.asset_id));

    // Each of these found another one than the one before, and holds no more than that.
    let many = MAX_MOVED + 5;
    let mut before = None;
    for n in 0..=many {
        let next = made((many - n) * 60 + 60, format!("f{n}"));
        let place = usize::try_from(n)? + 1;
        world
            .publish(&alice, asset, place, before.as_ref(), &next)
            .await?;
        before = Some(next);
    }
    let posture = world.of(&alice, 7).await?;
    assert_eq!(
        told(&posture),
        times([("warning gone", MAX_MOVED), ("warning new", MAX_MOVED)])
    );
    assert!(posture.changes.moved_truncated);
    let added: i64 = posture.changes.days.iter().map(|day| day.added).sum();
    assert_eq!(added, many, "how many there were is told all the same");
    world.end().await
}

/// A repository scanned every hour for weeks, of which every result has other
/// findings than the one before: looked for in all of the history, they would
/// take the page away. It is read here in the time a plane gives it, and what
/// was not looked for is told as not known, never as none.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_long_history_is_answered_in_the_time_there_is() -> Outcome {
    let mut world = World::new().await?;
    let (alice, hers) = world.owner_of(7, 2).await?;
    let [asset, young] = hers.as_slice() else {
        return Err("two repositories".into());
    };
    let now = world.clock().await?;
    let made = |n: i64, findings: i64| Made {
        at: now - (900 - n) * 3_600 - 300,
        took: 60,
        whole: true,
        rules: 1,
        dated: true,
        found: (0..findings)
            .map(|i| (format!("r{n}-{i}"), ("critical", "confirmed")))
            .collect(),
    };
    let mut history: Vec<Made> = (0..899).map(|n| made(n, 60)).collect();
    world.publish_all(&alice, asset, &history).await?;
    let address = world.scratch.role(&ASSET_WRITES).await?;
    let plane = AssetStore::connect_lazy_in(&address, "public", Limits::DEFAULT).map_err(fail)?;
    // The latest results are looked at for as far as the bound goes, and no further.
    let looked = |history: &[Made]| {
        let mut left = MAX_SOUGHT;
        let costs = history.iter().enumerate().skip(1).rev();
        costs
            .take_while(|(older, made)| {
                left -= i64::try_from(made.found.len() * older).unwrap_or(i64::MAX);
                left >= 0
            })
            .count()
    };
    let read = |plane: AssetStore| {
        let (p, w) = (alice.principal.clone(), alice.workspace.clone());
        async move {
            let posture = plane.posture(&p, &w, None, 30).await;
            let standing = plane.findings(&p, &w, None).await;
            Ok::<_, Failure>((
                posture.map_err(fail)?.map_err(fail)?,
                standing.map_err(fail)?.map_err(fail)?,
            ))
        }
    };
    let (posture, standing) = read(plane.clone()).await?;
    let some = i64::try_from(looked(&history) * 60)?;
    assert!(some > 0 && some < 60 * 720, "a part of the results: {some}");
    assert_eq!(
        told(&posture),
        times([("critical gone", some), ("critical new", some)])
    );
    assert!(posture.changes.moved_truncated);
    // Thirty days are twenty-nine whole ones and what has passed of today, which may be a minute.
    let added: i64 = posture.changes.days.iter().map(|day| day.added).sum();
    assert!(
        added >= 60 * 28 * 24,
        "what each result says of itself is told of all"
    );
    assert_eq!(
        (standing.tracked.len(), standing.resolved_truncated),
        (60, true)
    );

    // One result more, with so many that not even its own can all be looked for.
    let last = made(899, 450);
    world
        .publish(&alice, asset, 899, history.last(), &last)
        .await?;
    history.push(last);
    // And another repository, of which nothing is old enough to be near its day.
    let of_young = [("s", "serious", "confirmed"), ("w", "warning", "confirmed")];
    let of_young = Made {
        found: found(&of_young),
        ..made(890, 0)
    };
    world.publish_all(&alice, young, &[of_young]).await?;
    let (posture, standing) = read(plane.clone()).await?;
    assert_eq!((looked(&history), told(&posture)), (0, times([])));
    assert!(posture.changes.moved_truncated);
    // Five days before the seventh is near: of each that is younger, every result before that is asked.
    let older = history.iter().filter(|made| made.at < now - 5 * DAY);
    let sought = MAX_SOUGHT / i64::try_from(older.count())?;
    assert_eq!(
        due(&posture, asset),
        Due::from([("critical".to_owned(), [0, 0, 450 - sought])])
    );
    let none = |severity: &str| (severity.to_owned(), [0, 0, 0]);
    assert_eq!(
        due(&posture, young),
        Due::from([none("serious"), none("warning")]),
        "what needs no search is known, whatever the searches of another took"
    );
    assert_eq!(standing.tracked.len(), 452);
    assert!(standing.tracked.iter().all(|one| one.occurrences == 1));

    // One that the last result before its day had is past due by that alone, with no search, whatever those before it took.
    let late = history.iter().rev().find(|made| made.at < now - 7 * DAY);
    let stood = late.and_then(|made| made.found.last_key_value());
    let (stood, of_what) = stood.ok_or("a result from before the day")?;
    let mut next = Made {
        found: (0..450)
            .map(|i| (format!("a{i}"), ("critical", "confirmed")))
            .collect(),
        ..made(900, 0)
    };
    next.found.insert(stood.clone(), *of_what);
    world
        .publish(&alice, asset, 900, history.last(), &next)
        .await?;
    let (posture, _) = read(plane).await?;
    let known = due(&posture, asset).get("critical").copied();
    assert!(
        known.is_some_and(|[overdue, _, undated]| overdue == 1 && undated > 0),
        "{known:?}"
    );
    world.end().await
}
