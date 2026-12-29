//! What became of a workspace over the days that are asked for (NX-9) against
//! PostgreSQL. What each figure has to be is worked out here from what the
//! figure is defined as, by going through every result there is, one after the
//! other, and not by a statement of the store. The days are worked out from the
//! rules by which the clocks are changed, and not by the database.

// Each test is one scenario, read top to bottom.
#![allow(clippy::too_many_lines, clippy::arithmetic_side_effects)]
#![allow(clippy::many_single_char_names, clippy::similar_names)]
// A place that is not there ends the test, as it should.
#![allow(clippy::indexing_slicing)]

use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use nv_authority::clock::{rfc3339_micros, rfc3339_text};
use nv_authority::session::Instant;
use nv_authority_pg::activity::{self, Page, Recorded};
use nv_authority_pg::assets::{AssetStore, Refused};
use nv_authority_pg::period::Days;
use nv_authority_pg::posture::WINDOWS;
use nv_authority_pg::trends::{
    Advised, AdvisedAt, Answered, Changed, ChangesSame, Ended, Lasting, Learned, MOST_FOUND,
    MOST_LOOKED, MOST_REASONS, MOST_RESULTS, Moved, MovedSame, Open, OpenAt, OpenSame, ScanReason,
    ScanTimes, Trends,
};
use serde_json::{Value, json};

mod common;

use common::scanned::{CORRELATION, World, fail, whole_coverage};
use common::{Account, Failure, Outcome};

const HOUR: i64 = 3_600;
const DAY: i64 = 86_400;

/* ---- Days, by the rules that move the clocks ---- */

/// The number of a day since 1970, by the calendar.
fn day(text: &str) -> Result<i64, Failure> {
    let begins = rfc3339_micros(&format!("{text}T00:00:00Z")).ok_or("a day")?;
    Ok(begins / 1_000_000 / DAY)
}

fn text(seconds: i64) -> Result<String, Failure> {
    let instant = Instant::from_micros(seconds * 1_000_000);
    Ok(rfc3339_text(instant).ok_or("an instant")?)
}

fn day_text(day: i64) -> Result<String, Failure> {
    Ok(text(day * DAY)?.get(..10).ok_or("a day")?.to_owned())
}

/// The `n`th Sunday of a month, or its last where `n` is 0, as a day since 1970.
fn sunday(year: i64, month: i64, n: i64) -> Result<i64, Failure> {
    // 1970 began on a Thursday, so that a Sunday is a third day of seven.
    let of = |day: i64| (day + 4).rem_euclid(7);
    let first = day(&format!("{year:04}-{month:02}-01"))?;
    let sunday = first + (7 - of(first)).rem_euclid(7);
    if n > 0 {
        return Ok(sunday + 7 * (n - 1));
    }
    let next = day(&format!("{year:04}-{:02}-01", month + 1))?;
    Ok((0..5)
        .map(|n| sunday + 7 * n)
        .take_while(|day| *day < next)
        .last()
        .ok_or("a Sunday")?)
}

/// How far ahead of UTC the clocks of a zone are at an instant.
fn ahead(zone: &str, at: i64) -> Result<i64, Failure> {
    let year: i64 = text(at)?.get(..4).ok_or("a year")?.parse()?;
    Ok(match zone {
        "UTC" => 0,
        "Asia/Kolkata" => 5 * HOUR + HOUR / 2,
        "Pacific/Kiritimati" => 14 * HOUR,
        "Etc/GMT+12" => -12 * HOUR,
        // The European Union: from the last Sunday of March to that of October, at one o'clock UTC.
        "Europe/Paris" => {
            let summer = sunday(year, 3, 0)? * DAY + HOUR..sunday(year, 10, 0)? * DAY + HOUR;
            HOUR + if summer.contains(&at) { HOUR } else { 0 }
        }
        // The United States: from the second Sunday of March to the first of November, at two o'clock there.
        "America/New_York" => {
            let summer =
                sunday(year, 3, 2)? * DAY + 7 * HOUR..sunday(year, 11, 1)? * DAY + 6 * HOUR;
            -5 * HOUR + if summer.contains(&at) { HOUR } else { 0 }
        }
        _ => return Err("a zone that this test knows".into()),
    })
}

/// When a day begins in a zone. None of these change their clocks at midnight.
fn begins(zone: &str, day: i64) -> Result<i64, Failure> {
    let first = day * DAY - ahead(zone, day * DAY)?;
    Ok(day * DAY - ahead(zone, first)?)
}

struct Span {
    zone: &'static str,
    /// The first day and the last, as days since 1970.
    days: [i64; 2],
    /// Where each bucket begins, and then where the last ends.
    edges: Vec<i64>,
    /// Where the period of as many days before begins.
    before: i64,
    /// The moment it is asked at.
    now: i64,
}

impl Span {
    fn of(zone: &'static str, [first, last]: [i64; 2], now: i64) -> Result<Self, Failure> {
        let days = last - first + 1;
        let step = if days <= 31 { 1 } else { 7 };
        // Counted back from the end, seven days each, so that the last is whole.
        let mut starts: Vec<i64> = (0..=days)
            .map(|n| last + 1 - n * step)
            .take_while(|day| *day > first)
            .collect();
        starts.push(first);
        starts.reverse();
        let edges = starts.into_iter().map(|day| begins(zone, day));
        Ok(Self {
            zone,
            days: [first, last],
            edges: edges.collect::<Result<_, _>>()?,
            before: begins(zone, first - days)?,
            now,
        })
    }

    fn since(&self) -> i64 {
        self.edges.first().copied().unwrap_or(0)
    }

    fn until(&self) -> i64 {
        self.edges.last().copied().unwrap_or(0)
    }

    fn asked(&self) -> Result<Days, Failure> {
        let [from, to] = self.days.map(day_text);
        Ok(
            Days::read(Some(from?), Some(to?), Some(self.zone.to_owned()))
                .ok_or("days that may be asked for")?,
        )
    }

    /// The bucket that an instant is of.
    fn bucket(&self, at: i64) -> Option<usize> {
        self.edges
            .windows(2)
            .position(|of| matches!(of, [from, to] if (*from..*to).contains(&at)))
    }

    fn each<T: Clone>(&self, empty: T) -> Vec<T> {
        vec![empty; self.edges.len() - 1]
    }
}

/* ---- What there is, and what the figures are of it ---- */

/// A finding of a result: its id, how grave, and how sure.
type Found = BTreeMap<String, (&'static str, &'static str)>;

/// A result that was published: when, whether it read everything, by which
/// rules, and what it found.
#[derive(Clone)]
struct Made {
    at: i64,
    whole: bool,
    rules: u32,
    found: Found,
}

fn made(at: i64, found: &[(&str, &'static str)]) -> Made {
    let found = found
        .iter()
        .map(|(id, severity)| ((*id).to_owned(), (*severity, "confirmed")));
    Made {
        at,
        whole: true,
        rules: 0,
        found: found.collect(),
    }
}

fn alike(before: &Made, now: &Made) -> bool {
    before.whole && now.whole && before.rules == now.rules
}

/// What was decided about a finding, when, and until when.
#[derive(Clone)]
struct Decided {
    finding: String,
    disposition: &'static str,
    at: i64,
    until: Option<i64>,
}

/// A repository that is counted, with all there is of it.
#[derive(Clone, Default)]
struct Kept {
    results: Vec<Made>,
    decided: Vec<Decided>,
}

impl Kept {
    /// Its results by an instant, the latest last.
    fn by(&self, until: i64) -> &[Made] {
        let there = self.results.iter().take_while(|one| one.at < until).count();
        self.results.get(..there).unwrap_or_default()
    }

    /// Whether the latest that was decided about a finding by `until` holds it aside at `at`.
    fn aside(&self, finding: &str, until: i64, at: i64) -> bool {
        let of = self
            .decided
            .iter()
            .filter(|one| one.finding == finding && one.at < until);
        of.max_by_key(|one| one.at)
            .is_some_and(|one| one.disposition != "open" && one.until.is_none_or(|end| end > at))
    }

    /// What is open of its result in force; none where it has none.
    fn open(&self, until: i64, at: i64) -> Option<BTreeMap<[String; 2], i64>> {
        let latest = self.by(until).last()?;
        let mut counts = BTreeMap::new();
        for (id, (severity, verdict)) in &latest.found {
            if !self.aside(id, until, at) {
                *counts
                    .entry([*severity, *verdict].map(str::to_owned))
                    .or_default() += 1;
            }
        }
        Some(counts)
    }

    /// Everything that changed between two results that can be compared: when, `how`, the finding's kind,
    /// and of what is gone, for how many hours it was there, where that can be told.
    fn moved(&self, until: i64) -> Vec<(i64, &'static str, [&'static str; 2], Option<i64>)> {
        let results = self.by(until);
        let mut told = Vec::new();
        for (n, pair) in results.windows(2).enumerate() {
            let [before, now] = pair else { continue };
            if !alike(before, now) {
                continue;
            }
            let earlier = results.get(..n).unwrap_or_default();
            for (id, (severity, verdict)) in &now.found {
                if !before.found.contains_key(id) {
                    let known = earlier.iter().any(|one| one.found.contains_key(id));
                    told.push((
                        now.at,
                        if known { "back" } else { "new" },
                        [*severity, *verdict],
                        None,
                    ));
                }
            }
            for (id, (severity, verdict)) in &before.found {
                if !now.found.contains_key(id) {
                    let hours = began(results, n, id).map(|at| (now.at - at + HOUR - 1) / HOUR);
                    told.push((now.at, "gone", [*severity, *verdict], hours));
                }
            }
        }
        told
    }
}

/// When a finding came that the result `n` has: the first of the results in a
/// row that have it, where that one can be compared with the one before it.
fn began(results: &[Made], n: usize, id: &str) -> Option<i64> {
    let row = results
        .get(..=n)?
        .iter()
        .rev()
        .take_while(|one| one.found.contains_key(id))
        .count();
    let first = (n + 1).checked_sub(row)?;
    let before = results.get(first.checked_sub(1)?)?;
    results
        .get(first)
        .filter(|now| alike(before, now))
        .map(|now| now.at)
}

fn list(counts: BTreeMap<[String; 2], i64>) -> Vec<Open> {
    let any = counts.into_iter().filter(|(_, count)| *count > 0);
    any.map(|([severity, verdict], count)| Open {
        severity,
        verdict,
        count,
    })
    .collect()
}

fn sum<'a>(all: impl Iterator<Item = &'a BTreeMap<[String; 2], i64>>) -> Vec<Open> {
    let mut counts = BTreeMap::new();
    for (kind, count) in all.flatten() {
        *counts.entry(kind.clone()).or_default() += count;
    }
    list(counts)
}

fn kinds(moved: &[(&str, &str)]) -> Vec<MovedSame> {
    let mut counts = BTreeMap::new();
    for (severity, how) in moved {
        *counts
            .entry([(*severity).to_owned(), (*how).to_owned()])
            .or_insert(0) += 1;
    }
    counts
        .into_iter()
        .map(|([severity, how], count)| MovedSame {
            severity,
            how,
            count,
        })
        .collect()
}

/// The least of these that so many of a hundred do not pass.
fn at_most(sorted: &[i64], of: usize) -> Option<i64> {
    sorted
        .get((sorted.len() * of).div_ceil(100).checked_sub(1)?)
        .copied()
}

/// Holds what is told of findings against what it has to be.
fn holds(trends: &Trends, kept: &[Kept], span: &Span, what: &str) -> Outcome {
    let edges: Vec<String> = span
        .edges
        .iter()
        .map(|at| text(*at))
        .collect::<Result<_, _>>()?;
    let said: Vec<&String> = trends
        .period
        .buckets
        .iter()
        .map(|one| &one.from)
        .chain([&trends.period.to])
        .collect();
    assert_eq!(said, edges.iter().collect::<Vec<_>>(), "{what}: the days");
    assert_eq!(
        (&trends.period.from, trends.period.zone.as_str()),
        (&edges[0], span.zone),
        "{what}"
    );
    let joined = trends
        .period
        .buckets
        .windows(2)
        .all(|of| of[0].to == of[1].from);
    assert!(
        joined
            && trends
                .period
                .buckets
                .last()
                .is_some_and(|last| last.to == trends.period.to),
        "{what}"
    );

    // What was open, at the end of each bucket and as the period began. What is still to come is told as of now.
    let at = |until: i64| -> Vec<Option<BTreeMap<[String; 2], i64>>> {
        kept.iter()
            .map(|one| one.open(until, until.min(span.now)))
            .collect()
    };
    let open = |until: i64| {
        let each = at(until);
        Some(OpenAt {
            with_result: i64::try_from(each.iter().flatten().count()).unwrap_or(-1),
            counts: sum(each.iter().flatten()),
        })
    };
    let expected: Vec<Option<OpenAt>> = span
        .edges
        .iter()
        .skip(1)
        .map(|until| open(*until))
        .collect();
    assert_eq!(trends.open, expected, "{what}: open");
    let (then, now) = (at(span.since()), at(span.until()));
    let same = now.iter().zip(&then).filter(|(_, then)| then.is_some());
    assert_eq!(
        trends.open_same,
        Some(OpenSame {
            repositories: i64::try_from(then.iter().flatten().count())?,
            then: sum(then.iter().flatten()),
            now: sum(same.filter_map(|(now, _)| now.as_ref())),
        }),
        "{what}: the same repositories"
    );
    assert!(
        !trends.open_cut && !trends.changes_cut && !trends.lasting_cut,
        "{what}"
    );

    // What each result changed.
    let mut changes = span.each(Changed::default());
    let mut moved = span.each(BTreeMap::<[&str; 3], i64>::new());
    let mut lasted = BTreeMap::<&str, (Vec<i64>, i64)>::new();
    let (mut twice, mut before, mut after) = (0, Vec::new(), Vec::new());
    for one in kept {
        let results = one.by(span.until());
        for (n, now) in results.iter().enumerate() {
            let Some(of) = span.bucket(now.at).and_then(|n| changes.get_mut(n)) else {
                continue;
            };
            of.results += 1;
            match n.checked_sub(1).and_then(|n| results.get(n)) {
                None => of.first += 1,
                Some(last) => of.compared += i64::from(alike(last, now)),
            }
        }
        let every = one.moved(span.until());
        for (at, how, [severity, verdict], hours) in &every {
            if let Some(of) = span.bucket(*at).and_then(|n| moved.get_mut(n)) {
                *of.entry([severity, verdict, how]).or_default() += 1;
                if let Some(hours) = hours {
                    lasted.entry(severity).or_default().0.push(*hours);
                }
            }
        }
        if let Some((n, latest)) = results.iter().enumerate().next_back() {
            for (id, (severity, _)) in &latest.found {
                lasted.entry(severity).or_default().1 += i64::from(began(results, n, id).is_some());
            }
        }
        let compared = |from: i64, to: i64| {
            results.windows(2).any(
                |of| matches!(of, [last, now] if alike(last, now) && (from..to).contains(&now.at)),
            )
        };
        if compared(span.since(), span.until()) && compared(span.before, span.since()) {
            twice += 1;
            for (at, how, [severity, _], _) in every {
                if at >= span.since() {
                    after.push((severity, how));
                } else if at >= span.before {
                    before.push((severity, how));
                }
            }
        }
    }
    for (of, moved) in changes.iter_mut().zip(moved) {
        let moved = moved
            .into_iter()
            .map(|([severity, verdict, how], count)| Moved {
                severity: severity.to_owned(),
                verdict: verdict.to_owned(),
                how: how.to_owned(),
                count,
            });
        of.moved = moved.collect();
    }
    assert_eq!(trends.changes, changes, "{what}: what changed");
    assert_eq!(
        trends.changes_same,
        Some(ChangesSame {
            repositories: twice,
            then: kinds(&before),
            now: kinds(&after)
        }),
        "{what}: against as many days before"
    );
    let lasting = lasted
        .into_iter()
        .filter(|(_, (hours, open))| !hours.is_empty() || *open > 0);
    let lasting: Vec<Lasting> = lasting
        .map(|(severity, (mut hours, open))| {
            hours.sort_unstable();
            Lasting {
                severity: severity.to_owned(),
                count: i64::try_from(hours.len()).unwrap_or(-1),
                p50_hours: at_most(&hours, 50),
                p90_hours: at_most(&hours, 90),
                open,
            }
        })
        .collect();
    assert_eq!(trends.lasting, lasting, "{what}: how long they were there");
    Ok(())
}

/// A scan that ended without a result, or how one that had one went.
struct Scan {
    state: &'static str,
    stage: Option<&'static str>,
    reason: &'static str,
    trigger: &'static str,
    /// Seconds until it was started, and from then until it ended.
    took: [i64; 2],
}

impl World {
    async fn clock(&mut self) -> Result<i64, Failure> {
        let now = sqlx::query_scalar("SELECT extract(epoch FROM now())::int8");
        Ok(now.fetch_one(&mut self.owner).await?)
    }

    /// How many blocks of the tables here were ever read, and of their indexes.
    async fn blocks(&mut self) -> Result<i64, Failure> {
        // What this connection read itself is counted now, and not in a second.
        self.set("SELECT pg_stat_force_next_flush()".to_owned())
            .await?;
        let read = sqlx::query_scalar(
            "SELECT sum(heap_blks_read + heap_blks_hit + COALESCE(idx_blks_read, 0) + COALESCE(idx_blks_hit, 0))::int8 FROM pg_statio_user_tables",
        );
        Ok(read.fetch_one(&mut self.owner).await?)
    }

    /// Makes something else of what the test world holds, as its owner.
    async fn set(&mut self, statement: String) -> Outcome {
        sqlx::raw_sql(sqlx::AssertSqlSafe(statement))
            .execute(&mut self.owner)
            .await?;
        Ok(())
    }

    /// A result, as publishing one leaves it.
    async fn publish(
        &mut self,
        who: &Account,
        asset: &str,
        before: Option<&Made>,
        made: &Made,
    ) -> Outcome {
        let missing =
            |of: &Found, from: &Found| of.keys().filter(|id| !from.contains_key(*id)).count();
        let mut coverage = whole_coverage();
        let said = coverage.as_object_mut().ok_or("an object")?;
        said.insert("complete".to_owned(), made.whole.into());
        said.insert(
            "change".to_owned(),
            json!({
                "findings": made.found.len(), "complete": made.whole, "since": before.map(|_| "0".repeat(40)),
                "added": before.map_or(0, |before| missing(&made.found, &before.found)),
                "gone": before.map_or(0, |before| missing(&before.found, &made.found)),
                "alike": before.is_some_and(|before| alike(before, made)),
            }),
        );
        let (ids, rest): (Vec<&String>, Vec<(&str, &str)>) =
            made.found.iter().map(|(id, of)| (id, *of)).unzip();
        let (severities, verdicts): (Vec<&str>, Vec<&str>) = rest.into_iter().unzip();
        sqlx::query(
            "WITH s AS (
               INSERT INTO nv_code_scans(scan_id, workspace_id, asset_id, authority_id, authority_epoch, requested_by, idempotency_key, commit_sha, engine, engine_version,
                                         ruleset, ruleset_digest, state, reason, stage, attempts, max_attempts, budget_files, budget_bytes, budget_seconds,
                                         requested_at, started_at, claimed_at, finished_at, coverage, finding_count)
               SELECT gen_random_uuid(), g.workspace_id, g.asset_id, g.authority_id, g.epoch, $2::uuid, 'trends-' || $3 || '-' || left($1, 8), repeat('a', 40), 'uranus', '3.0.0',
                      'test', lpad($4::text, 64, '0'), 'succeeded', 'published', 'finished', 1, 3, 10, 1000, 60, to_timestamp($3 - 60), to_timestamp($3 - 50), to_timestamp($3 - 50),
                      to_timestamp($3), $5::jsonb, cardinality($6::text[])
                 FROM nv_asset_grants g WHERE g.asset_id = $1::uuid AND g.state = 'verified' RETURNING *)
             INSERT INTO nv_code_scan_findings(scan_id, workspace_id, finding_id, asset_id, commit_sha, engine_version, ruleset, rule_id, category, severity, verdict, title, why, fix, path, line)
             SELECT s.scan_id, s.workspace_id, f.id, s.asset_id, s.commit_sha, s.engine_version, s.ruleset, 'SEC-001', 'security', f.severity, f.verdict, 'Synthetic', '', '', 'a.js', 1
               FROM s, unnest($6::text[], $7::text[], $8::text[]) AS f(id, severity, verdict)",
        )
        .bind(asset)
        .bind(&who.principal)
        .bind(made.at)
        .bind(i32::try_from(made.rules)?)
        .bind(coverage.to_string())
        .bind(ids)
        .bind(severities)
        .bind(verdicts)
        .execute(&mut self.owner)
        .await?;
        Ok(())
    }

    async fn keep(&mut self, who: &Account, asset: &str, kept: &Kept) -> Outcome {
        for (n, made) in kept.results.iter().enumerate() {
            let before = n.checked_sub(1).and_then(|n| kept.results.get(n));
            self.publish(who, asset, before, made).await?;
        }
        for one in &kept.decided {
            sqlx::query(
                "INSERT INTO nv_code_finding_decisions(decision_id, workspace_id, asset_id, finding_id, disposition, reason, expires_at, decided_by, decided_at, idempotency_key)
                 VALUES (gen_random_uuid(), $1::uuid, $2::uuid, $3, $4, 'Synthetic', to_timestamp($5::int8), $6::uuid, to_timestamp($7::int8), 'trends-' || left($2, 8) || '-' || $3 || '-' || $7::text)",
            )
            .bind(&who.workspace)
            .bind(asset)
            .bind(&one.finding)
            .bind(one.disposition)
            .bind(one.until)
            .bind(&who.principal)
            .bind(one.at)
            .execute(&mut self.owner)
            .await?;
        }
        Ok(())
    }

    /// A scan that ended so, at this moment.
    async fn ended(
        &mut self,
        who: &Account,
        asset: &str,
        at: i64,
        scan: &Scan,
    ) -> Result<String, Failure> {
        let [waited, ran] = scan.took;
        let made = sqlx::query_scalar(
            "INSERT INTO nv_code_scans(scan_id, workspace_id, asset_id, authority_id, authority_epoch, requested_by, idempotency_key, commit_sha, engine, engine_version, ruleset,
                                       ruleset_digest, state, reason, stage, failed_stage, trigger, attempts, max_attempts, budget_files, budget_bytes, budget_seconds, requested_at, started_at, claimed_at,
                                       finished_at, coverage, finding_count)
             SELECT gen_random_uuid(), g.workspace_id, g.asset_id, g.authority_id, g.epoch, $2::uuid, gen_random_uuid()::text, repeat('b', 40), 'uranus', '3.0.0', 'test',
                    CASE WHEN $3 = 'succeeded' THEN repeat('a', 64) END, $3, $4, 'finished', $5, $6, 1, 3, 10, 1000, 60, to_timestamp($7 - $9 - $8), to_timestamp($7 - $9), to_timestamp($7 - $9),
                    to_timestamp($7), CASE WHEN $3 = 'succeeded' THEN $10::jsonb END, CASE WHEN $3 = 'succeeded' THEN 0 END
               FROM nv_asset_grants g WHERE g.asset_id = $1::uuid AND g.state = 'verified' RETURNING scan_id::text",
        );
        let made = made
            .bind(asset)
            .bind(&who.principal)
            .bind(scan.state)
            .bind(scan.reason)
            .bind(scan.stage);
        let made = made
            .bind(scan.trigger)
            .bind(at)
            .bind(waited)
            .bind(ran)
            .bind(whole_coverage().to_string());
        Ok(made.fetch_one(&mut self.owner).await?)
    }

    async fn ask(
        &self,
        who: &Account,
        days: &Days,
        of: [Option<&str>; 2],
    ) -> Result<Result<Trends, Refused>, Failure> {
        let read = self.store.trends(&who.principal, &who.workspace, days, of);
        read.await.map_err(fail)
    }

    async fn told(&self, who: &Account, span: &Span) -> Result<Trends, Failure> {
        self.ask(who, &span.asked()?, [None, None])
            .await?
            .map_err(fail)
    }
}

/// Numbers that are the same each time, and look like chance.
fn chance() -> impl FnMut(u64) -> i64 {
    let mut seed = 11_u64;
    move |of: u64| {
        seed = seed
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        i64::try_from((seed >> 33) % of).unwrap_or(0)
    }
}

/// Repositories with a history by chance: results that read a part, that ran by
/// other rules, findings that come, go and return, and decisions that begin,
/// run out and are taken back.
fn by_chance(many: usize, from: i64, to: i64) -> Vec<Kept> {
    const KINDS: [(&str, &str); 4] = [
        ("critical", "confirmed"),
        ("serious", "needs-validation"),
        ("warning", "confirmed"),
        ("serious", "confirmed"),
    ];
    let mut chance = chance();
    let mut one = || {
        let mut kept = Kept::default();
        let mut at = from + chance(20 * 86_400);
        while at < to && kept.results.len() < 40 {
            let found = (0..9_usize).zip(KINDS.iter().cycle());
            let found = found
                .filter(|_| chance(3) > 0)
                .map(|(n, kind)| (format!("f{n}"), *kind));
            let found: Found = found.collect();
            // Now and then what was found is what was found before.
            let found = match kept.results.last() {
                Some(last) if chance(3) == 0 => last.found.clone(),
                _ => found,
            };
            kept.results.push(Made {
                at,
                whole: chance(6) > 0,
                rules: u32::from(chance(8) == 0),
                found,
            });
            at += 1 + chance(9 * 86_400);
        }
        for n in 0..9 {
            let mut at = from;
            for _ in 0..chance(5) {
                at += 1 + chance(40 * 86_400);
                if at < to {
                    let disposition = ["false_positive", "accepted_risk", "open"]
                        [usize::try_from(chance(3)).unwrap_or(0)];
                    let until =
                        (disposition == "accepted_risk").then(|| at + 1 + chance(30 * 86_400));
                    kept.decided.push(Decided {
                        finding: format!("f{n}"),
                        disposition,
                        at,
                        until,
                    });
                }
            }
        }
        kept
    };
    (0..many).map(|_| one()).collect()
}

/* ---- The proofs ---- */

/// Whatever the history and the days, each figure is what it is defined as: on
/// both sides of UTC, with half an hour, over the change to summer time and the
/// one from it, by the day and by the week, of all, of one and of a connection.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn whatever_the_history_the_figures_are_their_definitions() -> Outcome {
    let mut world = World::new().await?;
    let (alice, hers) = world.owner_of(7, 6).await?;
    let (from, to) = (day("2025-08-01")? * DAY, day("2026-05-01")? * DAY);
    let kept = by_chance(hers.len(), from, to);
    for (asset, kept) in hers.iter().zip(&kept) {
        world.keep(&alice, asset, kept).await?;
    }
    assert!(kept.iter().map(|one| one.results.len()).sum::<usize>() > 100);
    let now = world.clock().await?;
    let spans = [
        ("UTC", "2025-10-01", "2025-10-31"),
        ("UTC", "2025-12-31", "2025-12-31"),
        ("Europe/Paris", "2025-10-20", "2025-11-05"),
        ("Europe/Paris", "2026-01-15", "2026-04-15"),
        ("Europe/Paris", "2025-09-01", "2025-12-01"),
        ("America/New_York", "2025-10-20", "2025-11-19"),
        ("America/New_York", "2026-02-20", "2026-03-31"),
        ("Asia/Kolkata", "2025-10-01", "2025-10-07"),
        ("Pacific/Kiritimati", "2025-11-01", "2025-11-30"),
        ("Etc/GMT+12", "2025-11-01", "2026-01-31"),
    ];
    let mut moved = 0;
    for (zone, first, last) in spans {
        let span = Span::of(zone, [day(first)?, day(last)?], now)?;
        let what = format!("{zone} {first} to {last}");
        let trends = world.told(&alice, &span).await?;
        holds(&trends, &kept, &span, &what)?;
        let results = trends.changes.iter().map(|one| one.results).sum::<i64>();
        moved += trends
            .changes
            .iter()
            .flat_map(|one| &one.moved)
            .map(|one| one.count)
            .sum::<i64>();
        let scans: i64 = trends.scans.iter().map(|one| one.succeeded).sum();
        assert_eq!(
            (scans, trends.scan_times.count),
            (results, results),
            "{what}"
        );
        for (asset, kept) in hers.iter().zip(&kept).take(2) {
            let one = world
                .ask(&alice, &span.asked()?, [Some(asset), None])
                .await?
                .map_err(fail)?;
            assert_eq!(
                (one.asset_id.as_deref(), one.scope.repositories),
                (Some(asset.as_str()), 1)
            );
            holds(
                &one,
                std::slice::from_ref(kept),
                &span,
                &format!("{what}, one"),
            )?;
        }
    }
    assert!(moved > 300, "there is enough that changed ({moved})");
    let connection: String =
        sqlx::query_scalar("SELECT connection_id::text FROM nv_asset_repositories LIMIT 1")
            .fetch_one(&mut world.owner)
            .await?;
    let span = Span::of("UTC", [day("2025-10-01")?, day("2025-10-31")?], now)?;
    let of_it = world
        .ask(&alice, &span.asked()?, [None, Some(&connection)])
        .await?
        .map_err(fail)?;
    assert_eq!(of_it.connection_id, Some(connection));
    holds(&of_it, &kept, &span, "of its connection")?;
    world.end().await
}

/// A day on which the clocks are changed has 23 or 25 hours, and today is what
/// it is where the reader is. A day that has not begun there is refused, and so
/// is a zone that the database does not know.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_day_is_one_of_the_readers_calendar() -> Outcome {
    let mut world = World::new().await?;
    let (alice, _) = world.owner_of(7, 1).await?;
    for (zone, day_of, hours) in [
        ("Europe/Paris", "2026-03-29", 23),
        ("Europe/Paris", "2025-10-26", 25),
        ("America/New_York", "2026-03-08", 23),
        ("America/New_York", "2025-11-02", 25),
        ("America/New_York", "2025-10-26", 24),
    ] {
        let span = Span::of(zone, [day(day_of)?; 2], 0)?;
        let trends = world.told(&alice, &span).await?;
        let read = [&trends.period.from, &trends.period.to].map(|at| rfc3339_micros(at));
        let [Some(from), Some(to)] = read else {
            return Err("instants".into());
        };
        assert_eq!((to - from) / 1_000_000, hours * HOUR, "{zone} {day_of}");
        assert_eq!(
            span.edges,
            [from / 1_000_000, to / 1_000_000],
            "{zone} {day_of}"
        );
    }
    for zone in [
        "UTC",
        "Pacific/Kiritimati",
        "Etc/GMT+12",
        "America/New_York",
    ] {
        let now = world.clock().await?;
        let today = (now + ahead(zone, now)?).div_euclid(DAY);
        let span = Span::of(zone, [today - 6, today], now)?;
        let trends = world.told(&alice, &span).await?;
        let as_of = rfc3339_micros(&trends.period.as_of).ok_or("an instant")? / 1_000_000;
        assert!(
            (span.edges[6]..span.until()).contains(&as_of),
            "{zone}: today is the last of them"
        );
        let tomorrow = Span::of(zone, [today, today + 1], now)?.asked()?;
        assert_eq!(
            world.ask(&alice, &tomorrow, [None, None]).await?,
            Err(Refused::OutOfRange),
            "{zone}"
        );
        // Where none are named it is the last thirty, with today.
        let usual = Days::read(None, None, Some(zone.to_owned())).ok_or("the usual days")?;
        let usual = world
            .ask(&alice, &usual, [None, None])
            .await?
            .map_err(fail)?;
        assert_eq!(
            (usual.period.buckets.len(), &usual.period.to),
            (30, &trends.period.to),
            "{zone}"
        );
    }
    let nowhere =
        Days::read(None, None, Some("Europe/Atlantis".to_owned())).ok_or("written as one is")?;
    assert_eq!(
        world.ask(&alice, &nowhere, [None, None]).await?,
        Err(Refused::OutOfRange)
    );
    world.end().await
}

/// A finding that comes, goes and returns is told each time as what it is. What
/// is not there in a scan that read a part, failed, or ran by other rules is
/// told as gone by none of them, nor by the next.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn only_what_can_be_compared_is_no_longer_found() -> Outcome {
    let mut world = World::new().await?;
    let (alice, hers) = world.owner_of(7, 1).await?;
    let [asset] = hers.as_slice() else {
        return Err("one repository".into());
    };
    let of = |text: &str| -> Result<i64, Failure> { Ok(day(text)? * DAY + 12 * HOUR) };
    let both = [("kept", "serious"), ("comes", "critical")];
    let [without, with] = [&both[..1], &both[..]];
    let mut kept = Kept {
        results: vec![
            made(of("2026-02-01")?, without),
            made(of("2026-02-02")?, with),
            made(of("2026-02-04")?, without),
            made(of("2026-02-05")?, with),
            Made {
                whole: false,
                ..made(of("2026-02-06")?, &[])
            },
            made(of("2026-02-07")?, with),
            Made {
                rules: 1,
                ..made(of("2026-02-08")?, &[])
            },
            Made {
                rules: 1,
                ..made(of("2026-02-09")?, &[])
            },
        ],
        decided: Vec::new(),
    };
    world.keep(&alice, asset, &kept).await?;
    let failed = Scan {
        state: "failed",
        stage: Some("reading"),
        reason: "worker_failed",
        trigger: "person",
        took: [3, 5],
    };
    world
        .ended(&alice, asset, of("2026-02-03")?, &failed)
        .await?;
    let now = world.clock().await?;
    let span = Span::of("UTC", [day("2026-02-01")?, day("2026-02-10")?], now)?;
    let trends = world.told(&alice, &span).await?;
    holds(
        &trends,
        std::slice::from_ref(&kept),
        &span,
        "as it was made",
    )?;
    let how: Vec<Vec<(&str, i64)>> = trends
        .changes
        .iter()
        .map(|one| {
            one.moved
                .iter()
                .map(|one| (one.how.as_str(), one.count))
                .collect()
        })
        .collect();
    let none = Vec::new;
    assert_eq!(
        how,
        [
            none(),
            vec![("new", 1)],
            none(),
            vec![("gone", 1)],
            vec![("back", 1)],
            none(),
            none(),
            none(),
            none(),
            none()
        ],
        "the part, the failure and the other rules made nothing go"
    );
    // It was there for two days, and of the second time nothing says when it went.
    let critical = Lasting {
        severity: "critical".to_owned(),
        count: 1,
        p50_hours: Some(48),
        p90_hours: Some(48),
        open: 0,
    };
    assert_eq!(trends.lasting, [critical]);
    let open: Vec<i64> = trends
        .open
        .iter()
        .flatten()
        .map(|one| one.counts.iter().map(|one| one.count).sum())
        .collect();
    assert_eq!(
        open,
        [1, 2, 2, 1, 2, 0, 2, 0, 0, 0],
        "what is in force is what the latest result says"
    );
    assert_eq!((trends.scans[2].failed, trends.scans[2].succeeded), (1, 0));

    // A decision holds a finding aside from when it is made to when it runs out or is taken back.
    kept.decided = vec![
        Decided {
            finding: "comes".to_owned(),
            disposition: "accepted_risk",
            at: of("2026-02-02")? + HOUR,
            until: Some(of("2026-02-03")?),
        },
        Decided {
            finding: "kept".to_owned(),
            disposition: "false_positive",
            at: of("2026-02-03")?,
            until: None,
        },
        Decided {
            finding: "kept".to_owned(),
            disposition: "open",
            at: of("2026-02-05")?,
            until: None,
        },
    ];
    let only = Kept {
        results: Vec::new(),
        decided: kept.decided.clone(),
    };
    world.keep(&alice, asset, &only).await?;
    let trends = world.told(&alice, &span).await?;
    holds(
        &trends,
        std::slice::from_ref(&kept),
        &span,
        "with what was decided",
    )?;
    let open: Vec<i64> = trends
        .open
        .iter()
        .flatten()
        .map(|one| one.counts.iter().map(|one| one.count).sum())
        .collect();
    assert_eq!(open, [1, 1, 1, 0, 2, 0, 2, 0, 0, 0]);
    let compared = |trends: &Trends| -> [i64; 2] {
        let moved = |one: &Changed| i64::try_from(one.moved.len()).unwrap_or(i64::MAX);
        let changes = trends.changes.iter();
        [
            changes.clone().map(|one| one.compared).sum(),
            changes.map(moved).sum(),
        ]
    };
    assert!(compared(&trends).iter().all(|many| *many > 0));

    // The same results, silent of what the repository waives: what they lack says nothing, so nothing came or went.
    let silent = "UPDATE nv_code_scans SET coverage = coverage - 'waived'";
    world.set(silent.to_owned()).await?;
    let trends = world.told(&alice, &span).await?;
    assert_eq!((compared(&trends), trends.lasting.len()), ([0, 0], 0));
    world.end().await
}

/// At its last bucket, which ends now, it says what the posture says of the
/// same moment; and over as many days the same changes. That holds with a
/// repository given up, one that was disconnected, one whose access ran out,
/// and decisions that did.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_last_bucket_says_what_the_posture_says() -> Outcome {
    let mut world = World::new().await?;
    let (alice, hers) = world.owner_of(7, 7).await?;
    let (bob, his) = world.owner_of(8, 2).await?;
    let now = world.clock().await?;
    // Never at the minute that it is now, so that nothing runs out while it is read.
    let kept = by_chance(hers.len(), now - 200 * DAY + 1_800, now);
    for (asset, kept) in hers.iter().zip(&kept) {
        world.keep(&alice, asset, kept).await?;
    }
    for asset in &his {
        world.keep(&bob, asset, &kept[0]).await?;
    }
    // One is given up and one disconnected: neither is counted. One whose access ran out is, as the posture has it.
    let (given_up, disconnected, lapsed) = (&hers[0], &hers[1], &hers[2]);
    let gone = world
        .store
        .deselect(&alice.principal, &alice.workspace, given_up, CORRELATION)
        .await;
    gone.map_err(fail)?.map_err(fail)?;
    world.set(format!(
        "UPDATE nv_asset_grants SET state = 'revoked', revoked_at = now(), revoked_reason = 'disconnected' WHERE asset_id = '{disconnected}';
         UPDATE nv_asset_grants SET proof_verified_at = now() - interval '2 days', issued_at = now() - interval '2 days', expires_at = now() - interval '1 minute' WHERE asset_id = '{lapsed}'"
    )).await?;
    let still = &kept[2..];
    for days in WINDOWS {
        let posture = world
            .store
            .posture(&alice.principal, &alice.workspace, None, days)
            .await;
        let posture = posture.map_err(fail)?.map_err(fail)?;
        let today = now.div_euclid(DAY);
        let span = Span::of("UTC", [today + 1 - i64::from(days), today], now)?;
        let trends = world.told(&alice, &span).await?;
        holds(&trends, still, &span, &format!("{days} days"))?;
        let mut open = BTreeMap::new();
        for one in &posture.open {
            *open
                .entry([one.severity.clone(), one.verdict.clone()])
                .or_default() += one.open;
        }
        let last = trends
            .open
            .last()
            .and_then(Option::as_ref)
            .ok_or("the last of them")?;
        assert_eq!(last.counts, list(open), "{days} days");
        let mut moved = BTreeMap::new();
        for one in trends.changes.iter().flat_map(|one| &one.moved) {
            *moved
                .entry((one.severity.as_str(), one.how.as_str()))
                .or_insert(0) += one.count;
        }
        let said = posture
            .changes
            .moved
            .iter()
            .map(|one| ((one.severity.as_str(), one.how.as_str()), one.count));
        assert!(!posture.changes.moved_truncated);
        assert_eq!(moved, said.collect(), "{days} days");
        let of = |f: fn(&Changed) -> i64| trends.changes.iter().map(f).sum::<i64>();
        let results: i64 = posture.changes.days.iter().map(|day| day.results).sum();
        let compared: i64 = posture.changes.days.iter().map(|day| day.compared).sum();
        assert_eq!(
            (of(|one| one.results), of(|one| one.compared)),
            (results, compared)
        );
        let left = kept[..2]
            .iter()
            .filter(|one| one.results.iter().any(|one| span.bucket(one.at).is_some()));
        assert_eq!(
            (trends.scope.repositories, trends.scope.left_out),
            (5, i64::try_from(left.count())?),
            "{days} days"
        );
        assert_eq!(trends.scope.with_result, 5);
        let named = posture.advisories.open.len();
        assert_eq!(
            trends.advisories,
            span.each(None),
            "nothing was ever judged ({named})"
        );
    }
    world.end().await
}

/// Of a workspace nothing is told to another, whatever the two have in common;
/// and what is not theirs is refused as what nobody has.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn each_workspace_is_told_of_its_own_alone() -> Outcome {
    let mut world = World::new().await?;
    let (alice, hers) = world.owner_of(7, 2).await?;
    let (bob, his) = world.owner_of(8, 1).await?;
    let (from, to) = (day("2025-10-01")? * DAY, day("2025-12-01")? * DAY);
    let same = by_chance(2, from, to);
    for (who, assets) in [(&alice, &hers), (&bob, &his)] {
        for (asset, kept) in assets.iter().zip(&same) {
            world.keep(who, asset, kept).await?;
            let failed = Scan {
                state: "failed",
                stage: None,
                reason: "worker_failed",
                trigger: "person",
                took: [3, 5],
            };
            world.ended(who, asset, to - 20 * DAY, &failed).await?;
        }
    }
    let now = world.clock().await?;
    let span = Span::of("UTC", [day("2025-11-01")?, day("2025-11-30")?], now)?;
    for (who, theirs) in [(&alice, &same[..]), (&bob, &same[..1])] {
        let trends = world.told(who, &span).await?;
        holds(&trends, theirs, &span, "each their own")?;
        assert_eq!(
            trends.scans.iter().map(|one| one.failed).sum::<i64>(),
            i64::try_from(theirs.len())?
        );
    }
    let days = span.asked()?;
    let connection =
        "SELECT connection_id::text FROM nv_asset_repositories WHERE asset_id = $1::uuid";
    let of_bob: String = sqlx::query_scalar(connection)
        .bind(&his[0])
        .fetch_one(&mut world.owner)
        .await?;
    let nobodys = "01234567-89ab-4cde-8f01-23456789abcd";
    for of in [
        [Some(his[0].as_str()), None],
        [Some(nobodys), None],
        [None, Some(of_bob.as_str())],
        [None, Some(nobodys)],
    ] {
        assert_eq!(
            world.ask(&alice, &days, of).await?,
            Err(Refused::Unknown),
            "{of:?}"
        );
    }
    // Whoever is no owner of it is told nothing, and is not told which it is.
    let stranger = Account {
        principal: bob.principal.clone(),
        workspace: alice.workspace.clone(),
    };
    assert_eq!(
        world.ask(&stranger, &days, [None, None]).await?,
        Err(Refused::NotOwner)
    );
    assert_eq!(
        world.ask(&stranger, &days, [Some(&hers[0]), None]).await?,
        Err(Refused::NotOwner)
    );
    world.end().await
}

/// Days without anything have an entry that says so, and what nothing can be
/// known of has none.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn days_without_anything_are_told_as_such() -> Outcome {
    let mut world = World::new().await?;
    let nobody = common::account(&mut world.owner).await?;
    let (alice, hers) = world.owner_of(7, 1).await?;
    let now = world.clock().await?;
    let today = now.div_euclid(DAY);
    let span = Span::of("UTC", [today - 39, today], now)?;
    for (who, repositories) in [(&nobody, 0), (&alice, 1)] {
        let trends = world.told(who, &span).await?;
        assert_eq!(
            (
                trends.scope.repositories,
                trends.scope.with_result,
                trends.scope.left_out
            ),
            (repositories, 0, 0)
        );
        assert_eq!(
            (trends.period.bucket, trends.period.buckets.len()),
            ("week", 6)
        );
        let nothing = Some(OpenAt {
            with_result: 0,
            counts: Vec::new(),
        });
        assert_eq!(trends.open, span.each(nothing));
        assert_eq!(
            (&trends.changes, &trends.scans),
            (&span.each(Changed::default()), &span.each(Ended::default()))
        );
        assert_eq!(
            (
                trends.lasting.len(),
                trends.scan_reasons.len(),
                trends.triggers.len(),
                trends.scan_times
            ),
            (0, 0, 0, ScanTimes::default())
        );
        assert_eq!(
            (&trends.advisories, &trends.advisories_from),
            (&span.each(None), &None),
            "no zeros where nobody judged"
        );
        assert_eq!(
            (trends.learned, trends.assurance),
            (Some(Learned::default()), span.each(Answered::default()))
        );
    }
    // One result, and three days later none: it is in force still.
    let one = Kept {
        results: vec![made(now - 3 * DAY, &[("a", "critical")])],
        decided: Vec::new(),
    };
    world.keep(&alice, &hers[0], &one).await?;
    let week = Span::of("UTC", [today - 6, today], now)?;
    let trends = world.told(&alice, &week).await?;
    holds(&trends, std::slice::from_ref(&one), &week, "one result")?;
    let with: Vec<i64> = trends
        .open
        .iter()
        .flatten()
        .map(|one| one.with_result)
        .collect();
    assert_eq!(with, [0, 0, 0, 1, 1, 1, 1]);
    world.end().await
}

/// Scans, pushes, advisories and earlier results are counted as they were
/// written down, and by when.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn what_was_written_down_is_counted_by_when_it_was() -> Outcome {
    const ENDS: [(&str, Option<&str>, &str); 5] = [
        ("succeeded", None, "published"),
        ("failed", Some("reading"), "worker_failed"),
        ("failed", None, "budget_spent"),
        ("cancelled", Some("queued"), "cancelled"),
        ("fenced", Some("claimed"), "authority_changed"),
    ];
    let mut world = World::new().await?;
    let (alice, hers) = world.owner_of(7, 3).await?;
    let (bob, his) = world.owner_of(8, 1).await?;
    let now = world.clock().await?;
    let today = now.div_euclid(DAY);
    let span = Span::of("UTC", [today - 29, today], now)?;
    let (w, p) = (alice.workspace.clone(), alice.principal.clone());

    let mut chance = chance();
    let (mut ended, mut reasons, mut triggers) = (
        span.each(Ended::default()),
        BTreeMap::new(),
        BTreeMap::new(),
    );
    let mut took = [Vec::new(), Vec::new()];
    for n in 0..60_i64 {
        let at = now - 3_600 - chance(40 * 86_400);
        let (state, stage, reason) = ENDS[usize::try_from(chance(5))?];
        let trigger = "person";
        let scan = Scan {
            state,
            stage,
            reason,
            trigger,
            took: [chance(90), 1 + chance(400)],
        };
        world
            .ended(&alice, &hers[usize::try_from(n % 3)?], at, &scan)
            .await?;
        world.ended(&bob, &his[0], at, &scan).await?;
        let Some(of) = span.bucket(at).and_then(|n| ended.get_mut(n)) else {
            continue;
        };
        *triggers.entry(trigger).or_insert(0) += 1;
        match state {
            "succeeded" => {
                of.succeeded += 1;
                took[0].push(scan.took[0]);
                took[1].push(scan.took[1]);
                continue;
            }
            "failed" => of.failed += 1,
            "cancelled" => of.cancelled += 1,
            _ => of.fenced += 1,
        }
        *reasons.entry((state, stage, reason)).or_insert(0_i64) += 1;
    }
    let trends = world.told(&alice, &span).await?;
    assert_eq!(trends.scans, ended);
    let told: BTreeMap<_, i64> = trends
        .scan_reasons
        .iter()
        .map(|one| {
            (
                (
                    one.state.as_str(),
                    one.stage.as_deref(),
                    one.reason.as_str(),
                ),
                one.count,
            )
        })
        .collect();
    assert_eq!(told, reasons);
    assert!(
        trends
            .scan_reasons
            .is_sorted_by(|one, next| one.count >= next.count),
        "the most frequent first"
    );
    assert_eq!(
        trends
            .triggers
            .iter()
            .map(|one| (one.what.as_str(), one.count))
            .collect::<BTreeMap<_, _>>(),
        triggers
    );
    for took in &mut took {
        took.sort_unstable();
    }
    let [waited, ran] = &took;
    assert!(waited.len() > 3);
    assert_eq!(
        trends.scan_times,
        ScanTimes {
            count: i64::try_from(ran.len())?,
            wait_p50: at_most(waited, 50),
            wait_p95: at_most(waited, 95),
            run_p50: at_most(ran, 50),
            run_p95: at_most(ran, 95)
        }
    );
    // More reasons than are told: the most frequent, as many as there is room for.
    for n in 0..=MOST_REASONS {
        world.set(format!("UPDATE nv_code_scans SET reason = 'made_up_{n}' WHERE scan_id = (SELECT scan_id FROM nv_code_scans WHERE workspace_id = '{w}' AND state = 'failed' AND reason NOT LIKE 'made%' LIMIT 1)")).await?;
    }
    let reasons: Vec<ScanReason> = world.told(&alice, &span).await?.scan_reasons;
    assert!(i64::try_from(reasons.len())? <= MOST_REASONS);

    // Pushes: two that were delivered, the first with a commit that was no longer the branch's; one move that a look found.
    let asset = &hers[0];
    let answered = Scan {
        state: "succeeded",
        stage: None,
        reason: "published",
        trigger: "person",
        took: [1, 1],
    };
    let scan = world.ended(&alice, asset, now - 2 * DAY, &answered).await?;
    world.set(format!(
        "INSERT INTO nv_asset_watches(watch_id, workspace_id, asset_id, approved_by, on_push, approved_at, expires_at, settled_at)
         VALUES (gen_random_uuid(), '{w}', '{asset}', '{p}', true, now() - interval '10 days', now() + interval '80 days', now());
         INSERT INTO nv_asset_events(event_id, version, workspace_id, asset_id, watch_id, authority_id, authority_epoch, issuer_id, source, delivery_id, payload_digest, kind, branch, after_sha, received_at,
                                     state, outcome, settled_at, scan_id)
         SELECT gen_random_uuid(), 1, g.workspace_id, g.asset_id, (SELECT watch_id FROM nv_asset_watches w WHERE w.asset_id = g.asset_id), g.authority_id, g.epoch, (SELECT issuer_id FROM nv_asset_issuers LIMIT 1),
                e.source, CASE WHEN e.source = 'delivery' THEN gen_random_uuid()::text END, CASE WHEN e.source = 'delivery' THEN encode(sha256(e.sha::bytea), 'hex') END, 'branch_moved', 'main', repeat(e.sha, 40),
                now() - interval '2 days' - e.lag * interval '1 second', 'settled', 'scan_queued', now() - interval '2 days', '{scan}'
           FROM nv_asset_grants g, (VALUES ('delivery', 'c', 30), ('delivery', 'b', 4), ('look', 'b', 1)) e(source, sha, lag) WHERE g.asset_id = '{asset}' AND g.state = 'verified'"
    )).await?;
    let learned = Learned {
        kept_from: None,
        pushes: 2,
        found: 1,
        superseded: 1,
        lag_p50: Some(4),
        lag_p95: Some(30),
    };
    assert_eq!(
        world.told(&alice, &span).await?.learned,
        Some(learned.clone())
    );
    // What is kept is of ninety days. Of days before nothing is told, and of some of them from when on.
    let long = Span::of("UTC", [today - 100, today - 20], now)?;
    let kept_from = world
        .told(&alice, &long)
        .await?
        .learned
        .and_then(|one| one.kept_from)
        .ok_or("since when")?;
    let kept_from = rfc3339_micros(&kept_from).ok_or("an instant")? / 1_000_000;
    assert!((kept_from - (now - 90 * DAY)).abs() < 120, "{kept_from}");
    let gone = Span::of("UTC", [today - 120, today - 95], now)?;
    assert_eq!(world.told(&alice, &gone).await?.learned, None);

    // Advisories: one from twenty days ago on, in two repositories; one from ten days to five days ago, that may be.
    world.set(format!(
        "INSERT INTO nv_workspace_advisories(workspace_id, advisory_id, revision, modified, severity, summary, known_since, since)
         VALUES ('{w}', 'GHSA-stands', repeat('d', 64), now(), 'high', 'Synthetic', now(), now()), ('{w}', 'GHSA-ended', repeat('d', 64), now(), NULL, 'Synthetic', now(), now());
         INSERT INTO nv_asset_advisories(judgement_id, workspace_id, asset_id, advisory_id, revision, ecosystem, name, version, source, direct, dev, path, state, uncertain, fixed, brought, scan_id, since, ended_at, ended_reason)
         SELECT gen_random_uuid(), '{w}', a.asset::uuid, a.id, repeat('d', 64), 'npm', 'pkg', '1.0.0', 'lock', true, false, 'package-lock.json', a.state, CASE WHEN a.state = 'possible' THEN 'declared' END, '2.0.0', 'inventory',
                '{scan}', now() - a.since * interval '1 day', now() - a.ended * interval '1 day', CASE WHEN a.ended IS NOT NULL THEN 'not_declared' END
           FROM (VALUES ('{0}', 'GHSA-stands', 'affected', 20, NULL::int), ('{1}', 'GHSA-stands', 'possible', 15, NULL), ('{0}', 'GHSA-ended', 'possible', 10, 5)) a(asset, id, state, since, ended)",
        hers[0], hers[1]
    )).await?;
    let trends = world.told(&alice, &span).await?;
    let high = Advised {
        severity: Some("high".to_owned()),
        affected: 1,
        possible: 0,
    };
    let other = Advised {
        severity: None,
        affected: 0,
        possible: 1,
    };
    let mut expected = span.each(Some(AdvisedAt {
        counts: vec![high.clone()],
        began: 0,
        ended: 0,
    }));
    for (n, of) in expected.iter_mut().enumerate() {
        // The thirtieth is today.
        let ago = 29 - i64::try_from(n)?;
        if ago > 20 {
            *of = None;
        } else if let Some(of) = of {
            if (6..=10).contains(&ago) {
                of.counts.push(other.clone());
            }
            of.began = i64::from(ago == 20) + i64::from(ago == 10);
            of.ended = i64::from(ago == 5);
        }
    }
    assert_eq!(trends.advisories, expected);
    let first = trends.advisories_from.as_deref().and_then(rfc3339_micros);
    let first = first.ok_or("since when")? / 1_000_000;
    assert!((first - (now - 20 * DAY)).abs() < 120, "{first}");

    // Answers about earlier results, of the repositories that are counted.
    world.set(format!(
        "INSERT INTO nv_asset_audit(audit_id, workspace_id, at, stage, decision, reason, correlation_id, asset_id, claims_recalled, claims_restored, claims_changed)
         SELECT gen_random_uuid(), o.w::uuid, now() - o.ago * interval '1 day', 'assurance', 'record', 'claims_changed', 'made', o.asset::uuid, o.recalled, o.restored, o.recalled + o.restored + 1
           FROM (VALUES ('{w}', '{0}', 3, 2, 1), ('{w}', '{1}', 3, 1, 0), ('{w}', '{1}', 40, 9, 9), ('{2}', '{3}', 3, 9, 9)) o(w, asset, ago, recalled, restored);
         INSERT INTO nv_assurance_claims(claim_id, workspace_id, asset_id, key, title, scope, outcome, scan_id, revision, engine, engine_version, engine_digest, observed_at, fresh_until, recorded_at)
         VALUES ('0a1b2c3d-0000-4000-8000-000000000001', '{w}', '{0}', 'scan.code', 'Synthetic', 'All of it.', 'pass', '{scan}', repeat('b', 40), 'uranus', '3.0.0', repeat('a', 64), now(), now() + interval '30 days', now());
         INSERT INTO nv_assurance_changes(claim_id, seq, workspace_id, asset_id, at, state, because)
         SELECT '0a1b2c3d-0000-4000-8000-000000000001', n, '{w}', '{0}', now() - n * interval '1 day', 'current', '[]' FROM generate_series(1, 3) n;
         INSERT INTO nv_assurance_records(record_id, workspace_id, asset_id, digest, name, revision, policy_id, policy_version, observed_at, submitted_by, document)
         VALUES ('0a1b2c3d-0000-4000-8000-000000000009', '{w}', '{0}', repeat('e', 64), 'Synthetic', repeat('b', 40), 'release', 1, now(), '{p}', '{{}}');
         INSERT INTO nv_assurance_claims(claim_id, workspace_id, asset_id, key, title, scope, outcome, record_id, revision, engine, engine_version, observed_at, fresh_until, recorded_at, signed)
         SELECT ('0a1b2c3d-0000-4000-8000-00000000001' || n)::uuid, '{w}', '{0}', 'record.' || n, 'Synthetic', 'All of it.', 'pass', '0a1b2c3d-0000-4000-8000-000000000009', repeat('b', 40), 'uranus', '3.0.0', now(), now() + interval '30 days', now(), n = 1
           FROM generate_series(1, 3) n;
         INSERT INTO nv_assurance_changes(claim_id, seq, workspace_id, asset_id, at, state, because)
         SELECT ('0a1b2c3d-0000-4000-8000-00000000001' || n)::uuid, 1, '{w}', '{0}', now() - interval '1 day', 'current', '[]' FROM generate_series(1, 3) n;
         INSERT INTO nv_assurance_revocations(workspace_id, policy_id, policy_version, reason, revoked_by, revoked_at)
         VALUES ('{w}', 'release', 1, 'Synthetic', '{p}', now() - interval '2 days'), ('{w}', 'release', 2, 'Synthetic', '{p}', now() - interval '2 days')",
        hers[0], hers[1], bob.workspace, his[0]
    )).await?;
    let trends = world.told(&alice, &span).await?;
    let mut expected = span.each(Answered::default());
    expected[26] = Answered {
        recalled: 3,
        restored: 1,
        written: 1,
        ..Answered::default()
    };
    expected[27] = Answered {
        revoked: 1,
        written: 1,
        ..Answered::default()
    };
    // One about a scan of ours, one about a check that a signed record states, and two that a record states alone.
    expected[28] = Answered {
        written: 4,
        signed: 1,
        stated: 2,
        ..Answered::default()
    };
    assert_eq!(
        trends.assurance, expected,
        "only the policy by which one of them has a record"
    );
    world.end().await
}

/// What is over a bound is told as cut, and never as a smaller number: moments
/// with too much behind them have no entry, and the later ones are whole. A
/// repository with too long a history is left out whole, and said to be.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn what_is_over_a_bound_is_told_as_cut() -> Outcome {
    let mut world = World::new().await?;
    let (alice, hers) = world.owner_of(7, 3).await?;
    let now = world.clock().await?;
    let today = now.div_euclid(DAY);
    let short = Kept {
        results: vec![
            made(now - 60 * DAY, &[("a", "critical")]),
            made(now - 4 * DAY, &[]),
            made(now - 3 * DAY, &[("b", "serious")]),
        ],
        decided: Vec::new(),
    };
    world.keep(&alice, &hers[0], &short).await?;
    let span = Span::of("UTC", [today - 6, today], now)?;
    let of_one = async |world: &World| {
        world
            .ask(&alice, &span.asked()?, [Some(&hers[0]), None])
            .await?
            .map_err(fail)
    };

    // Two results that together have as many findings as may be looked at, and one more.
    let half = MOST_LOOKED / 2;
    assert_eq!(MOST_LOOKED, MOST_FOUND);
    let big = |ago: i64, alike: bool| {
        format!(
        "WITH s AS (INSERT INTO nv_code_scans(scan_id, workspace_id, asset_id, authority_id, authority_epoch, requested_by, idempotency_key, commit_sha, engine, engine_version, ruleset, ruleset_digest,
                                             state, reason, stage, attempts, max_attempts, budget_files, budget_bytes, budget_seconds, requested_at, started_at, claimed_at, finished_at, coverage, finding_count)
                    SELECT gen_random_uuid(), g.workspace_id, g.asset_id, g.authority_id, g.epoch, g.grantee_principal_id, 'big-result-{ago}', repeat('a', 40), 'uranus', '3.0.0', 'test', repeat('0', 64), 'succeeded', 'published',
                           'finished', 1, 3, 10, 1000, 60, now() - interval '{ago} days', now() - interval '{ago} days', now() - interval '{ago} days', now() - interval '{ago} days',
                           jsonb_build_object('complete', true, 'waived', 'listed', 'change', jsonb_build_object('since', CASE WHEN {alike} THEN 'x' END, 'alike', {alike}, 'added', 1, 'gone', 1)), {half}
                      FROM nv_asset_grants g WHERE g.asset_id = '{}' AND g.state = 'verified' RETURNING *)
         INSERT INTO nv_code_scan_findings(scan_id, workspace_id, finding_id, asset_id, commit_sha, engine_version, ruleset, rule_id, category, severity, verdict, title, why, fix, path, line)
         SELECT s.scan_id, s.workspace_id, 'f{ago}-' || n, s.asset_id, s.commit_sha, s.engine_version, s.ruleset, 'SEC-001', 'security', 'warning', 'confirmed', 'x', '', '', 'a.js', 1 FROM s, generate_series(1, {half}) n",
        hers[1]
    )
    };
    for (ago, alike) in [(5, false), (2, true)] {
        world.set(big(ago, alike)).await?;
    }
    world.set("ANALYZE".to_owned()).await?;
    let trends = world.told(&alice, &span).await?;
    assert!(trends.open_cut && trends.open_same.is_none());
    let there: Vec<Option<i64>> = trends
        .open
        .iter()
        .map(|one| {
            one.as_ref()
                .map(|one| one.counts.iter().map(|one| one.count).sum())
        })
        .collect();
    // From the day on when the second is in force, with what the short one has then.
    assert_eq!(
        there,
        [
            None,
            None,
            None,
            None,
            Some(half + 1),
            Some(half + 1),
            Some(half + 1)
        ]
    );
    assert_eq!(trends.scope.with_result, 2, "known all the same");
    // Two halves are as many as may be looked at. The one repository's two results fit, with the short one's they do not: the one with more is left out.
    assert!(
        trends.changes_cut && trends.lasting_cut && trends.changes_same.is_none(),
        "{:?}",
        trends.lasting
    );
    let one = of_one(&world).await?;
    holds(
        &one,
        std::slice::from_ref(&short),
        &span,
        "of the short one alone",
    )?;
    let moved = |trends: &Trends| {
        trends
            .changes
            .iter()
            .map(|one| one.moved.clone())
            .collect::<Vec<_>>()
    };
    assert_eq!(
        (moved(&trends), &trends.lasting),
        (moved(&one), &one.lasting),
        "what is told is whole of whom it is told of"
    );

    // A repository with more results than may be looked through.
    world.set(format!(
        "INSERT INTO nv_code_scans(scan_id, workspace_id, asset_id, authority_id, authority_epoch, requested_by, idempotency_key, commit_sha, engine, engine_version, ruleset, ruleset_digest,
                                   state, reason, stage, attempts, max_attempts, budget_files, budget_bytes, budget_seconds, requested_at, started_at, claimed_at, finished_at, coverage, finding_count)
         SELECT gen_random_uuid(), g.workspace_id, g.asset_id, g.authority_id, g.epoch, g.grantee_principal_id, 'many-results-' || n, repeat('a', 40), 'uranus', '3.0.0', 'test', repeat('0', 64), 'succeeded', 'published', 'finished',
                1, 3, 10, 1000, 60, at, at, at, at, '{{\"complete\": true, \"waived\": \"listed\", \"change\": {{\"since\": \"x\", \"alike\": true, \"added\": 0, \"gone\": 0}}}}', 0
           FROM nv_asset_grants g, generate_series(1, {MOST_RESULTS}) n CROSS JOIN LATERAL (SELECT now() - n * interval '1 second' AS at) t WHERE g.asset_id = '{}' AND g.state = 'verified'",
        hers[2]
    )).await?;
    world.set("ANALYZE".to_owned()).await?;
    let trends = world.told(&alice, &span).await?;
    assert!(trends.changes_cut && trends.lasting_cut);
    assert_eq!(moved(&trends), moved(&one));
    let results: i64 = trends.changes.iter().map(|one| one.results).sum();
    assert!(
        results < MOST_RESULTS,
        "its results are not half counted ({results})"
    );
    world.end().await
}

/// A long history of results that can be compared with none, as those are from
/// before what a repository waives was listed, holds what it changed and no
/// more: a bound is not used up by results that found the same again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_old_history_is_no_longer_than_what_it_changed() -> Outcome {
    let mut world = World::new().await?;
    let (alice, hers) = world.owner_of(7, 1).await?;
    let now = world.clock().await?;
    let today = now.div_euclid(DAY);
    let short = Kept {
        results: vec![
            made(now - 60 * DAY, &[("a", "critical")]),
            made(now - 4 * DAY, &[]),
            made(now - 3 * DAY, &[("b", "serious")]),
        ],
        decided: Vec::new(),
    };
    world.keep(&alice, &hers[0], &short).await?;
    let span = Span::of("UTC", [today - 6, today], now)?;
    let before = world.told(&alice, &span).await?;
    holds(&before, std::slice::from_ref(&short), &span, "by itself")?;
    // Together they hold more findings than may be looked at.
    world.set(format!(
        "WITH s AS (INSERT INTO nv_code_scans(scan_id, workspace_id, asset_id, authority_id, authority_epoch, requested_by, idempotency_key, commit_sha, engine, engine_version, ruleset, ruleset_digest,
                                   state, reason, stage, attempts, max_attempts, budget_files, budget_bytes, budget_seconds, requested_at, started_at, claimed_at, finished_at, coverage, finding_count)
         SELECT gen_random_uuid(), g.workspace_id, g.asset_id, g.authority_id, g.epoch, g.grantee_principal_id, 'old-results-' || n, repeat('a', 40), 'uranus', '3.0.0', 'test', repeat('0', 64), 'succeeded', 'published', 'finished',
                1, 3, 10, 1000, 60, at, at, at, at, '{{\"complete\": true, \"change\": {{\"since\": \"x\", \"alike\": true, \"added\": 0, \"gone\": 0}}}}', 1000
           FROM nv_asset_grants g, generate_series(0, {MOST_FOUND} / 1000) n CROSS JOIN LATERAL (SELECT now() - interval '50 days' + n * interval '1 minute' AS at) t WHERE g.asset_id = '{0}' AND g.state = 'verified'
         RETURNING scan_id)
         INSERT INTO nv_code_scan_findings
         SELECT (jsonb_populate_record(NULL::nv_code_scan_findings, to_jsonb(f) || jsonb_build_object('scan_id', s.scan_id))).* FROM s, nv_code_scan_findings f WHERE f.asset_id = '{0}' AND f.severity = 'critical'",
        hers[0]
    )).await?;
    let after = world.told(&alice, &span).await?;
    assert!(!after.changes_cut && !after.lasting_cut);
    let told = |trends: &Trends| {
        let moved = trends.changes.iter().map(|one| one.moved.clone());
        (moved.collect::<Vec<_>>(), trends.lasting.clone())
    };
    assert_eq!(told(&after), told(&before));
    world.end().await
}

/// An answer is of one moment, whatever is published while it is read: every
/// result here finds one more, so that how many there are of each says of which
/// moment it is.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_answer_is_of_one_moment() -> Outcome {
    let mut world = World::new().await?;
    let (alice, hers) = world.owner_of(7, 1).await?;
    let now = world.clock().await?;
    let today = now.div_euclid(DAY);
    let span = Span::of("UTC", [today - 6, today], now)?;
    let store = world.store.clone();
    let (p, w, days) = (
        alice.principal.clone(),
        alice.workspace.clone(),
        span.asked()?,
    );
    let begun = Arc::new(AtomicUsize::new(0));
    let reads = Arc::clone(&begun);
    let reading = tokio::spawn(async move {
        let mut seen = Vec::new();
        while seen.last() != Some(&40) {
            reads.fetch_add(1, Ordering::SeqCst);
            let trends = store
                .trends(&p, &w, &days, [None, None])
                .await
                .map_err(|error| format!("{error:?}"))?
                .map_err(|error| format!("{error:?}"))?;
            let open: i64 = trends
                .open
                .last()
                .into_iter()
                .flatten()
                .flat_map(|one| &one.counts)
                .map(|one| one.count)
                .sum();
            let results: i64 = trends.changes.iter().map(|one| one.results).sum();
            let new: i64 = trends
                .changes
                .iter()
                .flat_map(|one| &one.moved)
                .map(|one| one.count)
                .sum();
            let there: i64 = trends.lasting.iter().map(|one| one.open).sum();
            let scans: i64 = trends.scans.iter().map(|one| one.succeeded).sum();
            let first = i64::from(results > 0);
            assert_eq!([results, new + first, there + first, scans], [open; 4]);
            seen.push(open);
        }
        Ok::<_, String>(seen)
    });
    let ids: Vec<String> = (0..40).map(|n| format!("f{n:02}")).collect();
    let mut results: Vec<Made> = Vec::new();
    for n in 1..=ids.len() {
        let found: Vec<(&str, &'static str)> = ids
            .iter()
            .take(n)
            .map(|id| (id.as_str(), "serious"))
            .collect();
        let next = made(now - 7_200 + i64::try_from(n)?, &found);
        // The next comes as soon as another reading has begun, and while that goes on.
        while begun.load(Ordering::SeqCst) < n && !reading.is_finished() {
            tokio::task::yield_now().await;
        }
        world
            .publish(&alice, &hers[0], results.last(), &next)
            .await?;
        results.push(next);
    }
    let mut seen = reading.await?.map_err(fail)?;
    assert!(seen.is_sorted(), "{seen:?}");
    seen.dedup();
    assert!(seen.len() > 10, "it was read while it changed: {seen:?}");
    world.end().await
}

/// The record of the activity, narrowed by when, by whom and by a text, all at
/// once; the counts by day are those of the records that a page then gives; and
/// each workspace sees its own.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_activity_is_narrowed_and_counted_alike() -> Outcome {
    let mut world = World::new().await?;
    let (alice, hers) = world.owner_of(7, 3).await?;
    let (bob, his) = world.owner_of(8, 1).await?;
    let from = day("2025-10-20")? * DAY;
    let (w, a, b) = (&alice.workspace, &alice.principal, &bob.principal);
    let scan = Scan {
        state: "succeeded",
        stage: None,
        reason: "published",
        trigger: "person",
        took: [1, 1],
    };
    let scanned = world.ended(&alice, &hers[0], from, &scan).await?;
    // The same records in both workspaces, at the same moments; one of `b` in the first is another member's to its reader.
    world.set(format!(
        "INSERT INTO nv_asset_audit(audit_id, workspace_id, at, stage, decision, reason, correlation_id, actor_principal_id, asset_id, job_id, finding_id)
         SELECT gen_random_uuid(), v.w, to_timestamp({from} + n * 5400), (ARRAY['scan', 'triage', 'connect'])[1 + n % 3], (ARRAY['allow', 'deny', 'record', 'record'])[1 + n % 4], 'made', 'made',
                (ARRAY['{a}'::uuid, '{b}'::uuid, NULL])[1 + n % 3], v.assets[1 + n % cardinality(v.assets)], CASE WHEN n % 5 = 0 THEN '{scanned}'::uuid END, CASE WHEN n % 7 = 0 THEN 'Finding-' || n END
           FROM generate_series(0, 299) n, (VALUES ('{w}'::uuid, ARRAY['{0}', '{1}', '{2}']::uuid[]), ('{3}'::uuid, ARRAY['{4}']::uuid[])) v(w, assets)",
        hers[0], hers[1], hers[2], bob.workspace, his[0]
    )).await?;
    let names: Vec<(String, String)> =
        sqlx::query_as("SELECT asset_id::text, lower(full_name) FROM nv_asset_repositories")
            .fetch_all(&mut world.owner)
            .await?;
    let names: BTreeMap<String, String> = names.into_iter().collect();
    let store = &world.store.clone();
    let every = async |page: Page| -> Result<Vec<activity::Event>, Failure> {
        let (mut all, mut before) = (Vec::new(), None);
        loop {
            let page = Page {
                before: before.take(),
                limit: Some(37),
                ..page.clone()
            };
            let read = store
                .activity_page(&alice.principal, &alice.workspace, page)
                .await
                .map_err(fail)?
                .map_err(fail)?;
            assert!(read.events.len() <= 37 && read.truncated == read.next_cursor.is_some());
            all.extend(read.events);
            match read.next_cursor {
                Some(next) => before = activity::Cursor::parse(&next),
                None => return Ok(all),
            }
        }
    };
    let whole = every(Page::default()).await?;
    assert!(whole.len() >= 300);
    let commit = "b".repeat(40);
    let some = |text: &str| Some(text.to_owned());
    let asks = [
        Page::default(),
        Page {
            from: Some((from + 5 * DAY) * 1_000_000),
            to: Some((from + 9 * DAY) * 1_000_000),
            ..Page::default()
        },
        Page {
            source: some("you"),
            ..Page::default()
        },
        Page {
            source: some("member"),
            decision: some("deny"),
            ..Page::default()
        },
        Page {
            source: some("service"),
            stage: some("connect"),
            asset_id: some(&hers[1]),
            ..Page::default()
        },
        Page {
            text: some("REPO-2"),
            ..Page::default()
        },
        Page {
            text: some("bbbbbbb"),
            ..Page::default()
        },
        Page {
            text: some(&scanned[..9]),
            source: some("you"),
            ..Page::default()
        },
        Page {
            text: some("finding-1"),
            ..Page::default()
        },
        Page {
            text: some("octo-8"),
            ..Page::default()
        },
        Page {
            text: some("100%"),
            ..Page::default()
        },
        Page {
            text: some("_"),
            scan_id: some(&scanned),
            ..Page::default()
        },
    ];
    let days =
        Days::read(some("2025-10-20"), some("2025-11-08"), some("Europe/Paris")).ok_or("days")?;
    let span = Span::of("Europe/Paris", [day("2025-10-20")?, day("2025-11-08")?], 0)?;
    for ask in asks {
        let holds = |event: &activity::Event| {
            let at = rfc3339_micros(&event.at).unwrap_or(0);
            let same = |asked: &Option<String>, is: Option<&str>| {
                asked.as_deref().is_none_or(|asked| is == Some(asked))
            };
            let text = ask.text.as_deref().map(str::to_lowercase);
            let begins = |of: Option<&str>, text: &str| {
                of.is_some_and(|of| of.to_lowercase().starts_with(text))
            };
            ask.from.is_none_or(|from| at >= from)
                && ask.to.is_none_or(|to| at < to)
                && same(&ask.stage, Some(&event.stage))
                && same(&ask.decision, Some(&event.decision))
                && same(&ask.asset_id, event.asset_id.as_deref())
                && same(&ask.scan_id, event.scan_id.as_deref())
                && same(&ask.source, Some(&event.actor))
                && text.is_none_or(|text| {
                    event
                        .asset_id
                        .as_ref()
                        .and_then(|asset| names.get(asset))
                        .is_some_and(|name| name.contains(&text))
                        || begins(event.scan_id.as_deref(), &text)
                        || begins(event.finding_id.as_deref(), &text)
                        || (event.scan_id.as_ref() == Some(&scanned) && commit.starts_with(&text))
                })
        };
        let expected: Vec<&activity::Event> = whole.iter().filter(|event| holds(event)).collect();
        let told = every(ask.clone()).await?;
        assert_eq!(told.iter().collect::<Vec<_>>(), expected, "{ask:?}");
        let mut counts = span.each(Recorded::default());
        for event in &expected {
            let at = rfc3339_micros(&event.at).ok_or("an instant")? / 1_000_000;
            let Some(of) = span.bucket(at).and_then(|n| counts.get_mut(n)) else {
                continue;
            };
            *match event.decision.as_str() {
                "allow" => &mut of.allow,
                "deny" => &mut of.deny,
                _ => &mut of.record,
            } += 1;
        }
        let read = store
            .activity_days(&alice.principal, &alice.workspace, &days, ask.clone())
            .await;
        let read = read.map_err(fail)?.map_err(fail)?;
        if ask.from.is_none() {
            assert_eq!((read.counts, read.cut), (Some(counts), false), "{ask:?}");
        }
    }
    // More than one answer looks through: no count, and a page that says from where to go on.
    world.set(format!(
        "INSERT INTO nv_asset_audit(audit_id, workspace_id, at, stage, decision, reason, correlation_id) SELECT gen_random_uuid(), '{w}', to_timestamp({from}) + n * interval '1 second', 'made', 'record', 'made', 'made'
           FROM generate_series(1, {}) n; ANALYZE nv_asset_audit",
        activity::MOST_LOOKED
    )).await?;
    let read = store
        .activity_days(
            &alice.principal,
            &alice.workspace,
            &days,
            Page {
                stage: some("triage"),
                ..Page::default()
            },
        )
        .await;
    let read = read.map_err(fail)?.map_err(fail)?;
    assert_eq!(
        (read.counts, read.cut),
        (None, true),
        "whatever it is narrowed to"
    );
    let rare = Page {
        source: some("you"),
        ..Page::default()
    };
    let first = store
        .activity_page(
            &alice.principal,
            &alice.workspace,
            Page {
                limit: Some(200),
                ..rare.clone()
            },
        )
        .await;
    let first = first.map_err(fail)?.map_err(fail)?;
    assert!(
        first.truncated && first.events.len() < 200,
        "it stopped where as many were looked at"
    );
    let told = every(rare).await?;
    let mine: Vec<&activity::Event> = whole.iter().filter(|event| event.actor == "you").collect();
    assert_eq!(
        told.iter().collect::<Vec<_>>(),
        mine,
        "and nothing is lost by going on"
    );
    let bobs = store
        .activity_days(&bob.principal, &bob.workspace, &days, Page::default())
        .await
        .map_err(fail)?
        .map_err(fail)?;
    let bobs: i64 = bobs
        .counts
        .ok_or("counts")?
        .iter()
        .map(|one| one.allow + one.deny + one.record)
        .sum();
    assert_eq!(bobs, 300);
    world.end().await
}

/// No field is left out, and each has the name that the contract gives it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_answer_has_every_field_that_it_is_said_to_have() -> Outcome {
    let mut world = World::new().await?;
    let (alice, _) = world.owner_of(7, 1).await?;
    let now = world.clock().await?;
    let today = now.div_euclid(DAY);
    let trends = world
        .told(&alice, &Span::of("UTC", [today, today], now)?)
        .await?;
    let told: Value = serde_json::to_value(&trends)?;
    let names: Vec<&String> = told.as_object().ok_or("an object")?.keys().collect();
    let expected = "advisories advisoriesFrom asOf assetId assurance bucket buckets changes changesCut changesSame connectionId contract from lasting lastingCut learned open openCut openSame scanReasons scanTimes scans scope to triggers zone";
    assert_eq!(names, expected.split(' ').collect::<Vec<_>>());
    assert_eq!(told.get("contract"), Some(&"nv.trends/1".into()));
    assert_eq!(
        told.pointer("/scanTimes"),
        Some(
            &json!({ "count": 0, "waitP50": null, "waitP95": null, "runP50": null, "runP95": null })
        )
    );
    assert_eq!(told.pointer("/learned/lagP95"), Some(&Value::Null));
    world.end().await
}

/// What another workspace has costs this one nothing: beside ten thousand rows
/// of each kind that another has, as many blocks are read for an answer as
/// beside none, but for the depth of an index.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn what_another_has_is_not_looked_through() -> Outcome {
    let mut world = World::new().await?;
    // The database tidies a table up by itself once so much was written to it, and what that reads is counted with the rest.
    world.set("DO $$ DECLARE one record; BEGIN FOR one IN SELECT oid::regclass AS name FROM pg_class WHERE relkind = 'r' AND relnamespace = 'public'::regnamespace LOOP EXECUTE format('ALTER TABLE %s SET (autovacuum_enabled = off)', one.name); END LOOP; END $$".to_owned()).await?;
    let (alice, hers) = world.owner_of(7, 2).await?;
    let (bob, his) = world.owner_of(8, 1).await?;
    let now = world.clock().await?;
    let today = now.div_euclid(DAY);
    for (asset, kept) in hers.iter().zip(&by_chance(2, now - 60 * DAY, now - DAY)) {
        world.keep(&alice, asset, kept).await?;
    }
    let days = Span::of("UTC", [today - 29, today], now)?.asked()?;
    let address = world.scratch.role(&common::ASSET_WRITES).await?;
    let read = async |world: &mut World| -> Result<[i64; 4], Failure> {
        world.set("ANALYZE".to_owned()).await?;
        let mut told = [0; 4];
        for (place, of) in told.iter_mut().enumerate() {
            let before = world.blocks().await?;
            // Its connections are its own: what one read is known once it has ended.
            let store =
                AssetStore::connect_lazy_in(&address, "public", common::PATIENT).map_err(fail)?;
            let (p, w) = (alice.principal.as_str(), alice.workspace.as_str());
            let page = Page {
                text: Some("abcdef".to_owned()),
                ..Page::default()
            };
            match place {
                0 => drop(
                    store
                        .trends(p, w, &days, [None, None])
                        .await
                        .map_err(fail)?
                        .map_err(fail)?,
                ),
                1 => drop(
                    store
                        .activity_days(p, w, &days, page)
                        .await
                        .map_err(fail)?
                        .map_err(fail)?,
                ),
                2 => drop(
                    store
                        .activity_page(p, w, page)
                        .await
                        .map_err(fail)?
                        .map_err(fail)?,
                ),
                _ => drop(
                    store
                        .activity_page(p, w, Page::default())
                        .await
                        .map_err(fail)?
                        .map_err(fail)?,
                ),
            }
            drop(store);
            let mut last = before;
            for _ in 0..100 {
                tokio::time::sleep(std::time::Duration::from_millis(100)).await;
                let read = world.blocks().await?;
                if read > before && read == last {
                    break;
                }
                last = read;
            }
            *of = last - before;
        }
        Ok(told)
    };
    let alone = read(&mut world).await?;
    let (w, p, asset) = (&bob.workspace, &bob.principal, &his[0]);
    world.set(format!(
        "INSERT INTO nv_code_scans(scan_id, workspace_id, asset_id, authority_id, authority_epoch, requested_by, idempotency_key, commit_sha, engine, engine_version, ruleset, ruleset_digest,
                                   state, reason, stage, attempts, max_attempts, budget_files, budget_bytes, budget_seconds, requested_at, started_at, claimed_at, finished_at, coverage, finding_count)
         SELECT gen_random_uuid(), g.workspace_id, g.asset_id, g.authority_id, g.epoch, g.grantee_principal_id, 'theirs-' || n, repeat('a', 40), 'uranus', '3.0.0', 'test', repeat('0', 64), 'succeeded', 'published', 'finished',
                1, 3, 10, 1000, 60, at, at, at, at, '{{\"complete\": true, \"waived\": \"listed\", \"change\": {{\"since\": \"x\", \"alike\": true, \"added\": 1, \"gone\": 1}}}}', 1
           FROM nv_asset_grants g, generate_series(1, 10000) n CROSS JOIN LATERAL (SELECT now() - n * interval '5 minutes' AS at) t WHERE g.asset_id = '{asset}' AND g.state = 'verified';
         INSERT INTO nv_code_scan_findings(scan_id, workspace_id, finding_id, asset_id, commit_sha, engine_version, ruleset, rule_id, category, severity, verdict, title, why, fix, path, line)
         SELECT s.scan_id, s.workspace_id, 'f1', s.asset_id, s.commit_sha, s.engine_version, s.ruleset, 'SEC-001', 'security', 'warning', 'confirmed', 'x', '', '', 'a.js', 1 FROM nv_code_scans s WHERE s.asset_id = '{asset}';
         INSERT INTO nv_code_finding_decisions(decision_id, workspace_id, asset_id, finding_id, disposition, reason, decided_by, decided_at, idempotency_key)
         SELECT gen_random_uuid(), '{w}', '{asset}', 'f' || n, 'false_positive', 'Synthetic', '{p}', now() - n * interval '5 minutes', 'theirs-' || n FROM generate_series(1, 10000) n;
         INSERT INTO nv_asset_audit(audit_id, workspace_id, at, stage, decision, reason, correlation_id, asset_id, job_id, claims_recalled, claims_restored, claims_changed)
         SELECT gen_random_uuid(), s.workspace_id, s.finished_at, 'assurance', 'record', 'claims_changed', 'made', s.asset_id, s.scan_id, 1, 1, 2 FROM nv_code_scans s WHERE s.asset_id = '{asset}';
         INSERT INTO nv_asset_watches(watch_id, workspace_id, asset_id, approved_by, on_push, approved_at, expires_at, settled_at)
         VALUES (gen_random_uuid(), '{w}', '{asset}', '{p}', true, now() - interval '10 days', now() + interval '80 days', now());
         INSERT INTO nv_asset_events(event_id, version, workspace_id, asset_id, watch_id, authority_id, authority_epoch, issuer_id, source, kind, branch, after_sha, received_at, state, outcome, settled_at, scan_id)
         SELECT gen_random_uuid(), 1, s.workspace_id, s.asset_id, (SELECT watch_id FROM nv_asset_watches LIMIT 1), s.authority_id, 1, (SELECT issuer_id FROM nv_asset_issuers LIMIT 1), 'look', 'branch_moved', 'main', s.commit_sha,
                s.finished_at, 'settled', 'scan_queued', s.finished_at, s.scan_id FROM nv_code_scans s WHERE s.asset_id = '{asset}';
         INSERT INTO nv_workspace_advisories(workspace_id, advisory_id, revision, modified, severity, summary, known_since, since)
         SELECT '{w}', 'GHSA-' || n, repeat('d', 64), now(), 'high', 'Synthetic', now(), now() FROM generate_series(1, 10000) n;
         INSERT INTO nv_asset_advisories(judgement_id, workspace_id, asset_id, advisory_id, revision, ecosystem, name, version, source, direct, dev, path, state, brought, scan_id, since)
         SELECT gen_random_uuid(), '{w}', '{asset}', 'GHSA-' || n, repeat('d', 64), 'npm', 'pkg', '1', 'lock', true, false, 'package-lock.json', 'affected', 'inventory',
                (SELECT scan_id FROM nv_code_scans WHERE asset_id = '{asset}' LIMIT 1), now() - n * interval '5 minutes' FROM generate_series(1, 10000) n"
    )).await?;
    let beside = read(&mut world).await?;
    for (what, (alone, beside)) in ["trends", "by day", "by a text", "a page"]
        .iter()
        .zip(alone.into_iter().zip(beside))
    {
        assert!(
            alone > 0 && beside < 2 * alone + 100,
            "{what}: {alone} blocks alone, and {beside} beside another"
        );
    }
    world.end().await
}
