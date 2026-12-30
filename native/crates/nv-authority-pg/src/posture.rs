//! What an owner is shown first of a workspace (ADR-128): where its
//! repositories stand now, what became of that over a number of days, and what
//! of it asks for a person first.
//!
//! Every figure is counted here, in one snapshot and under the owner's scope,
//! so two of them never speak of different moments and none is cut. None is a
//! score: how grave a finding is, how sure, what was decided of it and how old
//! the answer is stay four things.
//!
//! **What is counted.** Repositories that are selected and that their
//! installation still lists. A repository given up keeps its history and is in
//! no figure.
//!
//! **What changed** is told only between two results that can be compared, as
//! the later one kept it when it was published ([`crate::scans`]): both read
//! whole, under the same rules, with the same sources asked. A finding that is
//! gone from the later is no longer found. Whether anybody repaired it is not
//! known here, and is not said. Every other result is counted as one that was
//! not compared.
//!
//! **A day** is one of UTC, and the days asked for end with today.

use std::time::{Duration, Instant};

use nv_authority::assurance::{Outcome as Came, State};
use serde::Serialize;
use sqlx::Row;
use sqlx::postgres::PgRow;

use crate::advisories::Standing as Feed;
use crate::assets::{AssetStore, Outcome, Scope};
use crate::assurance::Assured;
use crate::assurance_view;
use crate::findings::{Assessed, MAX_ASSETS, assessed, past};
use crate::scans::changed;
use crate::{Limits, StoreError, classify};

mod coverage;

pub use coverage::{Age, Components, Coverage, Files, Inventory};

/// How many days one may look back over.
pub const WINDOWS: [i32; 3] = [7, 30, 90];
/// The form of the answer, for whoever keeps one.
pub const CONTRACT: &str = "nv.posture/1";
/// The most results with a change whose findings are looked at, the latest
/// first, and how many findings those may hold together: what looking at them
/// costs goes by the second.
pub const MAX_MOVED: i64 = 500;
pub const MAX_COMPARED: i64 = 50_000;
/// How far the results before may be searched for the findings that are new to
/// one: so many findings times so many results. No other figure of a result
/// tells how long that takes, which grows for as long as a repository is
/// scanned.
pub const MAX_SOUGHT: i64 = 250_000;
/// How many findings are told as the first to look at.
pub const MAX_FIRST: i64 = 10;

/// The repositories that are counted, as [`reach`] told them: `$2`.
pub(crate) const COUNTED: &str =
    "counted AS MATERIALIZED (SELECT c.asset_id FROM unnest($2::text[]::uuid[]) AS c(asset_id))";
/// The first moment of the days asked for.
const FROM: &str = "((date_trunc('day', now() AT TIME ZONE 'UTC') - make_interval(days => $3::int - 1)) AT TIME ZONE 'UTC')";
/// Which result `o` of the repository `c` is its latest, as [`crate::findings::scopes`] has it.
const LATEST: &str = "o.workspace_id = $1::uuid AND o.asset_id = c.asset_id AND o.state = 'succeeded' ORDER BY o.finished_at DESC, o.scan_id LIMIT 1";
/// Whether the decision `d` still holds a finding aside.
const ASIDE: &str =
    "COALESCE(d.disposition <> 'open' AND (d.expires_at IS NULL OR d.expires_at > now()), false)";
const TIME: &str = "'YYYY-MM-DD\"T\"HH24:MI:SS\"Z\"'";
/// Each advisory that ever named a version of the repositories `counted`: when
/// it first did, whether it does, and when it last ended. One that begins again,
/// since its feed restated it or another version or repository is named, named
/// one before.
pub(crate) const ADVISED: &str = "each AS (
            SELECT o.advisory_id, min(o.since) AS since, bool_or(o.ended_at IS NULL) AS names,
                   (array_agg(o.ended_reason ORDER BY o.ended_at DESC NULLS LAST))[1] AS reason, max(o.ended_at) AS ended_at
              FROM counted CROSS JOIN LATERAL (SELECT * FROM nv_asset_advisories t WHERE t.workspace_id = $1::uuid AND t.asset_id = counted.asset_id OFFSET 0) o GROUP BY 1),
          latest AS (
            SELECT DISTINCT ON (o.asset_id, o.advisory_id, o.ecosystem, o.name, o.version) o.advisory_id, o.ended_reason
              FROM counted CROSS JOIN LATERAL (SELECT 1 FROM nv_asset_advisory_judgements t WHERE t.workspace_id = $1::uuid AND t.asset_id = counted.asset_id AND t.found > t.kept OFFSET 0) j
             CROSS JOIN LATERAL (SELECT * FROM nv_asset_advisories t WHERE t.workspace_id = $1::uuid AND t.asset_id = counted.asset_id OFFSET 0) o
             ORDER BY o.asset_id, o.advisory_id, o.ecosystem, o.name, o.version, o.since DESC)";
/// Whether one of them, of which the workspace was told `a`, ended and names
/// nothing any more. One that lost its place among those kept to graver ones may
/// still name what it did, and is not told as ended: for as long as that is the
/// last word on what it named there, more is found there than is kept, and it
/// was not withdrawn.
pub(crate) const NAMES_NONE: &str = "NOT each.names AND (a.withdrawn IS NOT NULL OR a.advisory_id NOT IN (SELECT l.advisory_id FROM latest l WHERE l.ended_reason = 'not_kept'))";

/// How many findings of the latest result of a repository are open, and how
/// many a decision holds aside, of one severity and as sure as the engine is.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct OpenCount {
    pub asset_id: String,
    pub severity: String,
    /// `confirmed` or `needs-validation`, as the engine gives it.
    pub verdict: String,
    pub open: i64,
    pub decided: i64,
    /// Of those open, how many were first seen longer ago than the repository
    /// gives to act, how many are near that day, and how many have none, since
    /// the latest result names no days: as the Findings page has it (`dueOf`).
    pub overdue: i64,
    pub soon: i64,
    pub undated: i64,
}

/// A day with a result: how many there were, how many of them could be
/// compared with the one before, and what those found anew and no longer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Day {
    pub day: String,
    pub results: i64,
    pub compared: i64,
    pub added: i64,
    pub gone: i64,
}

/// How often a finding of a severity was `new` (never found before), came
/// `back` (an earlier result had it), or was `gone`. One that comes and goes
/// is counted each time.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Moved {
    pub severity: String,
    pub how: String,
    pub count: i64,
}

/// How often something was said: a decision, by what it came to, or a reason.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Said {
    pub what: String,
    pub count: i64,
}

/// What became of the findings in these days.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Changes {
    /// The days with a result, the earliest first.
    pub days: Vec<Day>,
    /// Results with none before them: what they found is where counting begins.
    pub first: i64,
    /// Results that could not be compared with the one before.
    pub not_compared: i64,
    pub moved: Vec<Moved>,
    /// Whether more results changed something than were looked at for `moved`:
    /// than the bounds let be, or than there was time for, which are all.
    pub moved_truncated: bool,
    pub decided: Vec<Said>,
    /// Repositories with a result in these days that are counted no more:
    /// what became of those is in none of these figures.
    pub left_out: i64,
}

/// How the repositories are followed, each by the last approval there is of it
/// ([`crate::watch`]). One that nobody ever asked to follow is in none.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Followed {
    pub active: i64,
    pub paused: i64,
    /// Those that ended, by why: `owner`, `access_ended`, `expired` or `approver_not_owner`.
    pub ended: Vec<Said>,
    /// Of those active, how many could not be asked about the last time.
    pub failing: i64,
    /// Pushes to those active that no look has answered yet.
    pub pending: i64,
    /// When the one of those active that was asked about longest ago was asked
    /// about; none while one of them never was.
    pub looked_at: Option<String>,
}

/// The scans that wait or run now, and what became of those that ended in
/// these days.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Scans {
    pub queued: i64,
    pub running: i64,
    pub succeeded: i64,
    pub failed: i64,
    /// Cancelled, or fenced off since its authority changed.
    pub stopped: i64,
    /// In how many seconds, from when it was asked for, half of those that
    /// succeeded were done, and 95 of 100. None where none succeeded.
    pub p50_seconds: Option<i64>,
    pub p95_seconds: Option<i64>,
}

/// How many advisories name a version of a repository, each once, however many
/// repositories it names. How many name one, and whether that is by its latest
/// scan and the feed as it is, is said of each repository (`assets[].known`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AdvisoryCount {
    /// As its database rates it: none where it does not.
    pub severity: Option<String>,
    pub affected: i64,
    pub possible: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Advisories {
    pub feed: Option<Feed>,
    pub open: Vec<AdvisoryCount>,
    /// How many came to name one of the repositories for the first time in these days.
    pub begun: i64,
    /// How many ended in these days and name none of them any longer, by why.
    pub ended: Vec<Said>,
}

/// What of the claims of a repository may be relied on, counted as the
/// Assurance page counts them: those that something took the place of are in none.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
#[allow(clippy::struct_excessive_bools)] // each is a fact of its own, as the page says it
pub struct Relied {
    pub asset_id: String,
    pub full_name: String,
    pub access: bool,
    pub asked: bool,
    /// When they were last asked about; none if they never were.
    pub reviewed_at: Option<String>,
    pub uncompared: bool,
    /// Passes that stand, and those of them that nobody here checked: a record states them, and nobody signed that, or
    /// somebody whose signature counts did.
    pub holds: i64,
    pub stated: i64,
    pub signed: i64,
    pub failed: i64,
    /// To be checked again, or being so.
    pub again: i64,
    pub unasked: i64,
    pub unknown: i64,
    pub truncated: bool,
}

/// An open finding, as far as a list of what to look at first tells of it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct First {
    pub finding_id: String,
    pub rule_id: String,
    pub severity: String,
    pub verdict: String,
    pub title: String,
    pub path: Option<String>,
    pub line: Option<i32>,
    pub asset_id: String,
    pub full_name: String,
    /// When the first result that has it was finished.
    pub first_seen: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Posture {
    pub contract: &'static str,
    /// The moment that all of it is true of.
    pub as_of: String,
    pub days: i32,
    /// The first of the days.
    pub from: String,
    /// The one repository that was asked for.
    pub asset_id: Option<String>,
    /// Every repository that is selected or was scanned, each with where it
    /// stands. Those that are not counted are here too.
    pub assets: Vec<Assessed>,
    pub assets_truncated: bool,
    /// How far those of them that are counted were read.
    pub coverage: Coverage,
    pub inventory: Inventory,
    pub components: Components,
    pub open: Vec<OpenCount>,
    pub changes: Changes,
    pub followed: Followed,
    pub scans: Scans,
    pub advisories: Advisories,
    pub assurance: Vec<Relied>,
    /// Whether there are more repositories with claims than are told of here.
    pub assurance_truncated: bool,
    /// The gravest open findings, the surest of them first.
    pub first: Vec<First>,
}

/// Counts the newest claims of a repository as `tally` does (`assurance-model.ts`).
fn relied(one: &Assured) -> Relied {
    let mut told = Relied {
        asset_id: one.asset_id.clone(),
        full_name: one.full_name.clone(),
        access: one.access,
        asked: one.asked,
        reviewed_at: one.reviewed_at.clone(),
        uncompared: one.uncompared,
        truncated: one.truncated,
        ..Relied::default()
    };
    for claim in &one.claims {
        let current = claim.state.as_deref() == Some(State::Current.code());
        let holds = current && claim.outcome == Came::Pass.code();
        // Of a signature that does not count, no pass stands.
        if let Some(record) = claim.evidence.record.as_ref().filter(|_| holds) {
            let of = if record.signature.is_some() {
                &mut told.signed
            } else {
                &mut told.stated
            };
            *of = of.saturating_add(1);
        }
        let counted = match claim.state.as_deref() {
            None => &mut told.unasked,
            Some(_) if holds => &mut told.holds,
            Some(_) if current && claim.outcome == Came::Fail.code() => &mut told.failed,
            Some(state) if state == State::Stale.code() || state == State::Requalifying.code() => {
                &mut told.again
            }
            Some(_) => &mut told.unknown,
        };
        *counted = counted.saturating_add(1);
    }
    told
}

fn said(row: &PgRow) -> Result<Said, sqlx::Error> {
    Ok(Said {
        what: row.try_get("what")?,
        count: row.try_get("count")?,
    })
}

/// Of which workspace, of which repositories, and over how many days: the same
/// three for every statement below.
struct Ask<'a> {
    workspace: &'a str,
    counted: Vec<String>,
    days: i32,
}

impl Ask<'_> {
    /// The rows of a statement, which goes on after `counted`.
    async fn rows(
        &self,
        c: &mut sqlx::PgConnection,
        statement: &str,
    ) -> Result<Vec<PgRow>, sqlx::Error> {
        sqlx::query(sqlx::AssertSqlSafe(format!("WITH {COUNTED}{statement}")))
            .bind(self.workspace)
            .bind(&self.counted)
            .bind(self.days)
            .fetch_all(c)
            .await
    }
}

/// The clock of the snapshot, and the first of the days.
async fn moment(c: &mut sqlx::PgConnection, days: i32) -> Result<[String; 2], sqlx::Error> {
    let row = sqlx::query(sqlx::AssertSqlSafe(format!(
        "SELECT to_char(now() AT TIME ZONE 'UTC', {TIME}) AS as_of, to_char({FROM} AT TIME ZONE 'UTC', 'YYYY-MM-DD') AS first",
        FROM = FROM.replace("$3", "$1")
    )))
    .bind(days)
    .fetch_one(c)
    .await?;
    Ok([row.try_get("as_of")?, row.try_get("first")?])
}

/// Of which repositories an answer is.
pub(crate) struct Reach {
    /// Those that are counted.
    pub(crate) counted: Vec<String>,
    /// How many others had a result in the time.
    pub(crate) left_out: i64,
    /// Whether the workspace holds the repository and the connection asked for.
    pub(crate) known: bool,
}

/// Which repositories are counted, of the one repository or of the one
/// connection when those are given, and how many are not that had a result
/// between the two moments, which are of the database's own form.
///
/// It is asked once for all that an answer tells: to ask it again in every
/// statement took longer than some of them do. The grants are read once and
/// each repository looked up in them: joined, they were gone through anew for
/// every repository where the database misjudged how many there are.
pub(crate) async fn reach(
    c: &mut sqlx::PgConnection,
    workspace: &str,
    [asset, connection]: [Option<&str>; 2],
    [from, to]: [&str; 2],
) -> Result<Reach, sqlx::Error> {
    let row = sqlx::query(
        "WITH granted AS MATERIALIZED (
            SELECT g.asset_id FROM nv_asset_grants g WHERE g.workspace_id = $1::uuid AND ($2::uuid IS NULL OR g.asset_id = $2::uuid) AND g.state = 'verified'
         ), of AS MATERIALIZED (
            SELECT r.asset_id, r.presence = 'listed' AND COALESCE(r.asset_id IN (SELECT granted.asset_id FROM granted), false) AS counted FROM nv_asset_repositories r
             WHERE r.workspace_id = $1::uuid AND ($2::uuid IS NULL OR r.asset_id = $2::uuid) AND ($3::uuid IS NULL OR r.connection_id = $3::uuid))
         SELECT ARRAY(SELECT of.asset_id::text FROM of WHERE of.counted) AS counted,
                (SELECT count(*) FROM of WHERE NOT of.counted AND EXISTS (
                    SELECT 1 FROM nv_code_scans s WHERE s.workspace_id = $1::uuid AND s.asset_id = of.asset_id AND s.state = 'succeeded'
                       AND s.finished_at >= $4::timestamptz AND s.finished_at < $5::timestamptz)) AS left_out,
                ($2::uuid IS NULL OR EXISTS (SELECT 1 FROM of))
                AND ($3::uuid IS NULL OR EXISTS (SELECT 1 FROM nv_asset_connections n WHERE n.workspace_id = $1::uuid AND n.connection_id = $3::uuid)) AS known",
    )
    .bind(workspace)
    .bind(asset)
    .bind(connection)
    .bind(from)
    .bind(to)
    .fetch_one(c)
    .await?;
    Ok(Reach {
        counted: row.try_get("counted")?,
        left_out: row.try_get("left_out")?,
        known: row.try_get("known")?,
    })
}

/// Until when an answer has time, and how long one statement of it may take.
#[derive(Clone, Copy)]
struct Time {
    until: Instant,
    statement: Duration,
}

impl Time {
    /// A tenth of the time is kept for what comes after the last search.
    fn of(limits: Limits) -> Self {
        let kept = limits.read.checked_div(10).unwrap_or_default();
        let now = Instant::now();
        let until = now.checked_add(limits.read.saturating_sub(kept));
        Self {
            until: until.unwrap_or(now),
            statement: limits.statement,
        }
    }

    /// Gives the statement that comes next one of so many `parts` of the time
    /// that is left. [`found`] says what came of it, and ends that.
    async fn give(self, c: &mut sqlx::PgConnection, parts: u32) -> Result<(), sqlx::Error> {
        let left = self.until.saturating_duration_since(Instant::now());
        let part = left.checked_div(parts).unwrap_or(left).min(self.statement);
        // None at all is told as the least there is: the database takes 0 for no bound.
        let bound = part.as_millis().max(1);
        let begin = format!("SAVEPOINT search; SET LOCAL statement_timeout = {bound}");
        sqlx::raw_sql(sqlx::AssertSqlSafe(begin)).execute(c).await?;
        Ok(())
    }
}

/// What a search found that had a part of the time ([`Time::give`]), or none
/// where that was too short for it: how much there is to look through may take
/// a part of the answer, which is said, and never the answer.
async fn found<T>(
    c: &mut sqlx::PgConnection,
    search: Result<T, sqlx::Error>,
) -> Result<Option<T>, sqlx::Error> {
    let found = match search {
        Err(error) if classify(&error) == StoreError::TimedOut => None,
        other => Some(other?),
    };
    sqlx::raw_sql("ROLLBACK TO SAVEPOINT search")
        .execute(c)
        .await?;
    Ok(found)
}

/// Whether one of the results that `when` names has the finding `s`.
///
/// A moment in `when` has to be a column. Row-level security lets a comparison
/// go by the index only where nothing in it could tell of a hidden row, and one
/// with the days worked out inside it is not of that kind: every result would
/// be read, for each finding.
fn seen(when: &str) -> String {
    format!(
        "EXISTS (SELECT 1 FROM nv_code_scans o JOIN nv_code_scan_findings h ON h.scan_id = o.scan_id AND h.finding_id = s.finding_id
                  WHERE o.workspace_id = $1::uuid AND o.asset_id = s.asset_id AND o.state = 'succeeded' AND {when})"
    )
}

/// How many findings are open, and how long they have been known.
///
/// Near is the last quarter of the days, a week at most and a day at least. A
/// finding that the newest result of before its day has is past due, and that
/// is one look. Any other is young or came back, and only the results before
/// tell which: those searches are bounded, the gravest first, and of a finding
/// that is not searched for no day is known: past the bound `most`, which is
/// [`MAX_SOUGHT`] where there is time. One with no result old enough is on time
/// without a search, however much others took of the bound.
///
/// Each repository is looked up by itself, here and in every statement below,
/// and what is held aside in one list of all. Joined to lists that it had made
/// itself, the database misjudged how long they were, and went through one for
/// each line of the other.
async fn open(
    c: &mut sqlx::PgConnection,
    ask: &Ask<'_>,
    most: i64,
) -> Result<Vec<OpenCount>, sqlx::Error> {
    let statement = format!(
        ", terms AS MATERIALIZED (
            SELECT c.asset_id, l.scan_id, l.sla FROM counted c CROSS JOIN LATERAL (
                   SELECT o.scan_id, o.coverage -> 'sla' AS sla FROM nv_code_scans o WHERE {LATEST}) l
             WHERE $3::int IS NOT NULL
         ), aside AS MATERIALIZED (
            SELECT c.asset_id, d.finding_id FROM counted c CROSS JOIN LATERAL (
                   SELECT DISTINCT ON (o.finding_id) o.finding_id, o.disposition, o.expires_at FROM nv_code_finding_decisions o
                    WHERE o.workspace_id = $1::uuid AND o.asset_id = c.asset_id ORDER BY o.finding_id, o.decided_at DESC, o.decision_id DESC) d
             WHERE {ASIDE}
         ), days AS MATERIALIZED (
            SELECT t.asset_id, t.scan_id, v.severity, d.days, now() - make_interval(days => d.days) AS late,
                   now() - make_interval(days => d.days - LEAST(7, GREATEST(1, ceil(d.days / 4.0)))::int) AS near
              FROM terms t CROSS JOIN (VALUES ('critical'), ('serious'), ('warning')) v(severity) CROSS JOIN LATERAL (SELECT (t.sla ->> v.severity)::int AS days) d
         ), before AS MATERIALIZED (
            SELECT d.*, (SELECT o.scan_id FROM nv_code_scans o WHERE o.workspace_id = $1::uuid AND o.asset_id = d.asset_id AND o.state = 'succeeded' AND o.finished_at < d.late
                          ORDER BY o.finished_at DESC, o.scan_id LIMIT 1) AS last_id,
                   (SELECT count(*) FROM nv_code_scans o WHERE o.workspace_id = $1::uuid AND o.asset_id = d.asset_id AND o.state = 'succeeded' AND o.finished_at < d.near) AS results
              FROM days d
         ), said AS MATERIALIZED (
            SELECT b.*, f.finding_id, f.verdict, f.aside,
                   NOT f.aside AND EXISTS (SELECT 1 FROM nv_code_scan_findings h WHERE h.scan_id = b.last_id AND h.finding_id = f.finding_id) AS stood
              FROM before b CROSS JOIN LATERAL (
                   SELECT i.finding_id, i.verdict, ((b.asset_id, i.finding_id) IN (SELECT aside.asset_id, aside.finding_id FROM aside)) IS TRUE AS aside
                     FROM nv_code_scan_findings i WHERE i.scan_id = b.scan_id AND i.severity = b.severity OFFSET 0) f
         ), sought AS MATERIALIZED (
            SELECT s.*, sum(s.results) OVER (ORDER BY CASE s.severity WHEN 'critical' THEN 0 WHEN 'serious' THEN 1 ELSE 2 END, s.results, s.asset_id, s.finding_id) AS so_far
              FROM said s WHERE NOT (s.aside OR s.stood OR s.days IS NULL) AND s.results > 0
         ), dated AS (
            SELECT s.asset_id, s.severity, s.verdict, s.aside, CASE WHEN s.aside THEN NULL WHEN s.days IS NULL THEN 'unknown' WHEN s.stood THEN 'overdue' END AS due
              FROM said s WHERE s.aside OR s.stood OR s.days IS NULL OR s.results = 0
             UNION ALL
            SELECT s.asset_id, s.severity, s.verdict, false, CASE WHEN s.so_far > {most} THEN 'unknown' WHEN {past} THEN 'overdue' WHEN {close} THEN 'soon' END FROM sought s)
         SELECT asset_id::text AS asset_id, severity, verdict, count(*) FILTER (WHERE NOT aside) AS open, count(*) FILTER (WHERE aside) AS decided,
                count(*) FILTER (WHERE due = 'overdue') AS overdue, count(*) FILTER (WHERE due = 'soon') AS soon, count(*) FILTER (WHERE due = 'unknown') AS undated
           FROM dated GROUP BY 1, 2, 3 ORDER BY 1, 2, 3",
        past = seen("o.finished_at < s.late"),
        close = seen("o.finished_at >= s.late AND o.finished_at < s.near"),
    );
    let rows = ask.rows(c, &statement).await?;
    rows.iter()
        .map(|row| {
            Ok(OpenCount {
                asset_id: row.try_get("asset_id")?,
                severity: row.try_get("severity")?,
                verdict: row.try_get("verdict")?,
                open: row.try_get("open")?,
                decided: row.try_get("decided")?,
                overdue: row.try_get("overdue")?,
                soon: row.try_get("soon")?,
                undated: row.try_get("undated")?,
            })
        })
        .collect()
}

/// What is [`open`], and whether what is new there is near its day or past it,
/// if half of the time that is left is enough to look for that. If it is not,
/// no day is known of what would have to be looked for.
async fn in_time(
    c: &mut sqlx::PgConnection,
    ask: &Ask<'_>,
    time: Time,
) -> Result<Vec<OpenCount>, sqlx::Error> {
    time.give(c, 2).await?;
    let dated = open(c, ask, MAX_SOUGHT).await;
    match found(c, dated).await? {
        Some(dated) => Ok(dated),
        None => open(c, ask, 0).await,
    }
}

/// The gravest of the findings that are `open`. How many there are of each kind
/// in each repository says which of them have the first: those are read, and no
/// other is.
async fn first(
    c: &mut sqlx::PgConnection,
    ask: &Ask<'_>,
    open: &[OpenCount],
) -> Result<Vec<First>, sqlx::Error> {
    let statement = format!(
        "WITH kind AS MATERIALIZED (
            SELECT k.*, COALESCE(sum(k.open) OVER (ORDER BY k.grave, k.unsure GROUPS BETWEEN UNBOUNDED PRECEDING AND 1 PRECEDING), 0) AS graver
              FROM (SELECT u.*, CASE u.severity WHEN 'critical' THEN 0 WHEN 'serious' THEN 1 ELSE 2 END AS grave, u.verdict <> 'confirmed' AS unsure
                      FROM unnest($2::text[]::uuid[], $3::text[], $4::text[], $5::int8[]) AS u(asset_id, severity, verdict, open) WHERE u.open > 0) k
         ), named AS MATERIALIZED (
            SELECT k.*, r.full_name, k.graver + COALESCE(sum(k.open) OVER (PARTITION BY k.grave, k.unsure ORDER BY r.full_name GROUPS BETWEEN UNBOUNDED PRECEDING AND 1 PRECEDING), 0) AS before
              FROM kind k CROSS JOIN LATERAL (SELECT n.full_name FROM nv_asset_repositories n WHERE n.asset_id = k.asset_id AND n.workspace_id = $1::uuid OFFSET 0) r
             WHERE k.graver < {MAX_FIRST}
         ), gravest AS MATERIALIZED (
            SELECT f.*, c.asset_id, c.full_name, row_number() OVER (ORDER BY c.grave, c.unsure, c.full_name, f.path NULLS LAST, f.line NULLS LAST, f.finding_id) AS place
              FROM named c CROSS JOIN LATERAL (SELECT o.scan_id FROM nv_code_scans o WHERE {LATEST}) l
             CROSS JOIN LATERAL (
                   SELECT i.finding_id, i.rule_id, i.severity, i.verdict, i.title, i.path, i.line FROM nv_code_scan_findings i
                    WHERE i.scan_id = l.scan_id AND i.severity = c.severity AND i.verdict = c.verdict OFFSET 0) f
              LEFT JOIN LATERAL (
                   SELECT o.disposition, o.expires_at FROM nv_code_finding_decisions o WHERE o.workspace_id = $1::uuid AND o.asset_id = c.asset_id AND o.finding_id = f.finding_id
                    ORDER BY o.decided_at DESC, o.decision_id DESC LIMIT 1) d ON true
             WHERE c.before < {MAX_FIRST} AND NOT {ASIDE}
             ORDER BY place LIMIT {MAX_FIRST})
         SELECT g.finding_id, g.rule_id, g.severity, g.verdict, g.title, g.path, g.line, g.asset_id::text AS asset_id, g.full_name,
                to_char(s.first AT TIME ZONE 'UTC', {TIME}) AS first_seen
           FROM gravest g CROSS JOIN LATERAL (
                SELECT o.finished_at AS first FROM nv_code_scans o
                 WHERE o.workspace_id = $1::uuid AND o.asset_id = g.asset_id AND o.state = 'succeeded'
                   AND EXISTS (SELECT 1 FROM nv_code_scan_findings h WHERE h.scan_id = o.scan_id AND h.finding_id = g.finding_id OFFSET 0)
                 ORDER BY o.finished_at LIMIT 1) s
          ORDER BY g.place"
    );
    let of = |what: fn(&OpenCount) -> &str| open.iter().map(what).collect::<Vec<_>>();
    let rows = sqlx::query(sqlx::AssertSqlSafe(statement))
        .bind(ask.workspace)
        .bind(of(|one| &one.asset_id))
        .bind(of(|one| &one.severity))
        .bind(of(|one| &one.verdict))
        .bind(open.iter().map(|one| one.open).collect::<Vec<_>>())
        .fetch_all(c)
        .await?;
    rows.iter()
        .map(|row| {
            Ok(First {
                finding_id: row.try_get("finding_id")?,
                rule_id: row.try_get("rule_id")?,
                severity: row.try_get("severity")?,
                verdict: row.try_get("verdict")?,
                title: row.try_get("title")?,
                path: row.try_get("path")?,
                line: row.try_get("line")?,
                asset_id: row.try_get("asset_id")?,
                full_name: row.try_get("full_name")?,
                first_seen: row.try_get("first_seen")?,
            })
        })
        .collect()
}

/// The results of these days: whether each could be compared, and what it
/// changed, as that was kept beside it; and of those that changed something,
/// which are looked at. What a result kept is opened once: it says a great
/// deal else, and is read whole each time that something is taken from it.
///
/// What it found anew is searched for in every result before it, which tells
/// what is new from what came back: `sought` is how long that search is.
fn results() -> String {
    format!(
        ", results AS MATERIALIZED (
        SELECT t.*, t.moved AND t.nth <= {MAX_MOVED} AND (t.held <= {MAX_COMPARED} OR t.nth = 1) AND t.sought <= {MAX_SOUGHT} AS looked
          FROM (SELECT m.*, count(*) FILTER (WHERE m.moved) OVER latest AS nth, sum(m.finding_count) FILTER (WHERE m.moved) OVER latest AS held,
                       sum(m.added * m.older) FILTER (WHERE m.moved) OVER latest AS sought
                  FROM counted c CROSS JOIN LATERAL (
                       SELECT s.scan_id, s.finished_at, s.finding_count, h.change IS NOT NULL AND h.change ->> 'since' IS NULL AS is_first,
                              h.alike, h.added, h.gone, h.alike AND h.added + h.gone > 0 AS moved,
                              (SELECT count(*) FROM nv_code_scans o WHERE o.workspace_id = $1::uuid AND o.asset_id = c.asset_id AND o.state = 'succeeded'
                                                                      AND o.finished_at < {FROM}) + row_number() OVER (ORDER BY s.finished_at, s.scan_id) - 1 AS older
                         FROM nv_code_scans s CROSS JOIN LATERAL (
                              SELECT k.change, COALESCE((k.change ->> 'alike')::boolean, false) AS alike,
                                     COALESCE((k.change ->> 'added')::int8, 0) AS added, COALESCE((k.change ->> 'gone')::int8, 0) AS gone
                                FROM (SELECT {change} AS change OFFSET 0) k OFFSET 0) h
                        WHERE s.workspace_id = $1::uuid AND s.asset_id = c.asset_id AND s.state = 'succeeded' AND s.finished_at >= {FROM} OFFSET 0) m
                WINDOW latest AS (ORDER BY m.finished_at DESC, m.scan_id)) t)",
        change = changed("s")
    )
}

/// What the results that are `looked` at found anew, found again, and found no longer.
///
/// `OFFSET 0` keeps a look at one result what it is. Without it the planner may
/// read every finding of the table instead, of every workspace there is, since
/// it cannot tell how few results are looked at.
async fn moved(
    c: &mut sqlx::PgConnection,
    ask: &Ask<'_>,
    looked: &[String],
) -> Result<Vec<Moved>, sqlx::Error> {
    let rows = sqlx::query(
        "WITH paired AS MATERIALIZED (
            SELECT m.scan_id, m.asset_id, b.scan_id AS before_id, b.finished_at AS before_at
              FROM unnest($2::text[]::uuid[]) AS l(scan_id) CROSS JOIN LATERAL (
                   SELECT s.scan_id, s.asset_id, s.finished_at FROM nv_code_scans s WHERE s.scan_id = l.scan_id AND s.workspace_id = $1::uuid OFFSET 0) m
             CROSS JOIN LATERAL (
                   SELECT o.scan_id, o.finished_at FROM nv_code_scans o
                    WHERE o.workspace_id = $1::uuid AND o.asset_id = m.asset_id AND o.state = 'succeeded' AND o.scan_id <> m.scan_id AND o.finished_at <= m.finished_at
                    ORDER BY o.finished_at DESC, o.scan_id LIMIT 1) b
         ), fresh AS MATERIALIZED (
            SELECT p.asset_id, p.before_at, f.finding_id, f.severity
              FROM paired p CROSS JOIN LATERAL (SELECT i.finding_id, i.severity FROM nv_code_scan_findings i WHERE i.scan_id = p.scan_id OFFSET 0) f
             WHERE NOT EXISTS (SELECT 1 FROM nv_code_scan_findings o WHERE o.scan_id = p.before_id AND o.finding_id = f.finding_id OFFSET 0)
         ), told AS (
            SELECT n.severity, CASE WHEN EXISTS (
                     SELECT 1 FROM nv_code_scans e JOIN nv_code_scan_findings h ON h.scan_id = e.scan_id AND h.finding_id = n.finding_id
                      WHERE e.workspace_id = $1::uuid AND e.asset_id = n.asset_id AND e.state = 'succeeded' AND e.finished_at < n.before_at) THEN 'back' ELSE 'new' END AS how
              FROM fresh n
             UNION ALL
            SELECT o.severity, 'gone'
              FROM paired p CROSS JOIN LATERAL (SELECT i.finding_id, i.severity FROM nv_code_scan_findings i WHERE i.scan_id = p.before_id OFFSET 0) o
             WHERE NOT EXISTS (SELECT 1 FROM nv_code_scan_findings f WHERE f.scan_id = p.scan_id AND f.finding_id = o.finding_id OFFSET 0))
         SELECT severity, how, count(*) AS count FROM told GROUP BY 1, 2 ORDER BY 1, 2",
    )
    .bind(ask.workspace)
    .bind(looked)
    .fetch_all(c)
    .await?;
    rows.iter()
        .map(|row| {
            Ok(Moved {
                severity: row.try_get("severity")?,
                how: row.try_get("how")?,
                count: row.try_get("count")?,
            })
        })
        .collect()
}

/// What changed, but for what [`moved`]: that is asked of the results told
/// beside it, which are those that are looked at.
async fn changes(
    c: &mut sqlx::PgConnection,
    ask: &Ask<'_>,
    left_out: i64,
) -> Result<(Changes, Vec<String>), sqlx::Error> {
    let statement = format!(
        "{results}
         SELECT to_char(finished_at AT TIME ZONE 'UTC', 'YYYY-MM-DD') AS day, count(*) AS results, count(*) FILTER (WHERE alike) AS compared,
                COALESCE(sum(added) FILTER (WHERE alike), 0)::int8 AS added, COALESCE(sum(gone) FILTER (WHERE alike), 0)::int8 AS gone,
                count(*) FILTER (WHERE is_first) AS first, count(*) FILTER (WHERE NOT alike AND NOT is_first) AS not_compared,
                count(*) FILTER (WHERE moved AND NOT looked) AS passed_over, COALESCE(array_agg(scan_id::text) FILTER (WHERE looked), '{{}}') AS looked
           FROM results GROUP BY 1 ORDER BY 1",
        results = results()
    );
    let by_day = ask.rows(c, &statement).await?;
    let mut looked: Vec<String> = Vec::new();
    for row in &by_day {
        looked.extend(row.try_get::<Vec<String>, _>("looked")?);
    }
    let sum = |column: &str| {
        by_day.iter().try_fold(0_i64, |sum, row| {
            Ok::<_, sqlx::Error>(sum.saturating_add(row.try_get(column)?))
        })
    };
    let days = by_day
        .iter()
        .map(|row| {
            Ok(Day {
                day: row.try_get("day")?,
                results: row.try_get("results")?,
                compared: row.try_get("compared")?,
                added: row.try_get("added")?,
                gone: row.try_get("gone")?,
            })
        })
        .collect::<Result<_, sqlx::Error>>()?;
    let statement = format!(
        " SELECT d.disposition AS what, count(*) AS count
           FROM counted c CROSS JOIN LATERAL (
                SELECT o.disposition FROM nv_code_finding_decisions o WHERE o.workspace_id = $1::uuid AND o.asset_id = c.asset_id AND o.decided_at >= {FROM} OFFSET 0) d
          GROUP BY 1 ORDER BY 1"
    );
    let decided = ask.rows(c, &statement).await?;
    let changes = Changes {
        days,
        first: sum("first")?,
        not_compared: sum("not_compared")?,
        moved: Vec::new(),
        moved_truncated: sum("passed_over")? > 0,
        decided: decided.iter().map(said).collect::<Result<_, _>>()?,
        left_out,
    };
    Ok((changes, looked))
}

/// A repository is followed by the approval that stands, or else by the last
/// one there was, and is told of as [`crate::watch`] tells of it.
async fn followed(c: &mut sqlx::PgConnection, ask: &Ask<'_>) -> Result<Followed, sqlx::Error> {
    let statement = format!(
        ", each AS (
            SELECT DISTINCT ON (w.asset_id) w.watch_id,
                   CASE WHEN w.ended_at IS NOT NULL OR w.expires_at <= now() THEN COALESCE(w.ended_reason, 'expired')
                        WHEN w.paused_at IS NOT NULL THEN 'paused' ELSE 'active' END AS what,
                   w.failures > CASE WHEN w.look_until > now() THEN 1 ELSE 0 END AS failing,
                   CASE WHEN w.look_until <= now() THEN w.look_until ELSE w.settled_at END AS looked_at
              FROM counted JOIN nv_asset_watches w USING (asset_id) WHERE w.workspace_id = $1::uuid AND $3::int IS NOT NULL
             ORDER BY w.asset_id, w.ended_at IS NULL DESC, w.approved_at DESC)
         SELECT what, count(*) AS count, count(*) FILTER (WHERE failing) AS failing,
                sum((SELECT count(*) FROM nv_asset_events e WHERE e.watch_id = each.watch_id AND e.state = 'pending'))::int8 AS pending,
                CASE WHEN bool_and(looked_at IS NOT NULL) THEN to_char(min(looked_at) AT TIME ZONE 'UTC', {TIME}) END AS looked_at
           FROM each GROUP BY 1 ORDER BY 1"
    );
    let mut told = Followed::default();
    for row in ask.rows(c, &statement).await? {
        let one = said(&row)?;
        match one.what.as_str() {
            "active" => {
                told.active = one.count;
                told.failing = row.try_get("failing")?;
                told.pending = row.try_get("pending")?;
                told.looked_at = row.try_get("looked_at")?;
            }
            "paused" => told.paused = one.count,
            _ => told.ended.push(one),
        }
    }
    Ok(told)
}

async fn scans(c: &mut sqlx::PgConnection, ask: &Ask<'_>) -> Result<Scans, sqlx::Error> {
    let statement = format!(
        ", each AS (
            SELECT s.state, ceil(extract(epoch FROM s.finished_at - s.requested_at))::int8 AS took FROM counted JOIN nv_code_scans s USING (asset_id)
             WHERE s.workspace_id = $1::uuid AND (s.state IN ('queued', 'running') OR s.finished_at >= {FROM}))
         SELECT count(*) FILTER (WHERE state = 'queued') AS queued, count(*) FILTER (WHERE state = 'running') AS running,
                count(*) FILTER (WHERE state = 'succeeded') AS succeeded, count(*) FILTER (WHERE state = 'failed') AS failed,
                count(*) FILTER (WHERE state IN ('cancelled', 'fenced')) AS stopped,
                percentile_disc(0.5) WITHIN GROUP (ORDER BY took) FILTER (WHERE state = 'succeeded') AS p50,
                percentile_disc(0.95) WITHIN GROUP (ORDER BY took) FILTER (WHERE state = 'succeeded') AS p95
           FROM each"
    );
    let rows = ask.rows(c, &statement).await?;
    let row = rows.first().ok_or(sqlx::Error::RowNotFound)?;
    Ok(Scans {
        queued: row.try_get("queued")?,
        running: row.try_get("running")?,
        succeeded: row.try_get("succeeded")?,
        failed: row.try_get("failed")?,
        stopped: row.try_get("stopped")?,
        p50_seconds: row.try_get("p50")?,
        p95_seconds: row.try_get("p95")?,
    })
}

async fn advisories(
    c: &mut sqlx::PgConnection,
    ask: &Ask<'_>,
    feed: Option<Feed>,
) -> Result<Advisories, sqlx::Error> {
    let statement = ", named AS (
            SELECT o.advisory_id, bool_or(o.state = 'affected') AS affected FROM counted JOIN nv_asset_advisories o USING (asset_id)
             WHERE o.workspace_id = $1::uuid AND o.ended_at IS NULL AND $3::int IS NOT NULL GROUP BY 1)
         SELECT a.severity, count(*) FILTER (WHERE n.affected) AS affected, count(*) FILTER (WHERE NOT n.affected) AS possible
           FROM named n JOIN nv_workspace_advisories a ON a.workspace_id = $1::uuid AND a.advisory_id = n.advisory_id GROUP BY 1
          ORDER BY array_position(ARRAY['critical', 'high', 'moderate', 'low'], a.severity) NULLS LAST";
    let open = ask.rows(c, statement).await?;
    let statement = format!(
        ", {ADVISED}
         SELECT 'begun' AS what, count(*) AS count FROM each WHERE since >= {FROM}
          UNION ALL
         SELECT CASE WHEN a.withdrawn IS NULL THEN each.reason ELSE 'withdrawn' END, count(*)
           FROM each JOIN nv_workspace_advisories a ON a.workspace_id = $1::uuid AND a.advisory_id = each.advisory_id
          WHERE {NAMES_NONE} AND each.ended_at >= {FROM}
          GROUP BY 1 ORDER BY 1"
    );
    let moved = ask.rows(c, &statement).await?;
    let moved = moved.iter().map(said).collect::<Result<Vec<_>, _>>()?;
    let (begun, ended): (Vec<_>, Vec<_>) = moved.into_iter().partition(|one| one.what == "begun");
    Ok(Advisories {
        feed,
        open: open
            .iter()
            .map(|row| {
                Ok(AdvisoryCount {
                    severity: row.try_get("severity")?,
                    affected: row.try_get("affected")?,
                    possible: row.try_get("possible")?,
                })
            })
            .collect::<Result<_, sqlx::Error>>()?,
        begun: begun.first().map_or(0, |one| one.count),
        ended,
    })
}

impl AssetStore {
    /// Where the workspace stands, or one repository of it, and what became of
    /// that over the last `days`, with today.
    ///
    /// # Errors
    ///
    /// [`crate::assets::Refused::Unknown`] for a repository that this workspace does not
    /// hold, [`crate::assets::Refused::NotOwner`], and any [`crate::StoreError`].
    pub async fn posture(
        &self,
        principal: &str,
        workspace: &str,
        asset: Option<&str>,
        days: i32,
    ) -> Outcome<Posture> {
        let (p, w) = (principal.to_owned(), workspace.to_owned());
        let a = asset.map(str::to_owned);
        let time = Time::of(self.limits);
        self.snapshot(
            Scope::Owner {
                principal,
                workspace,
            },
            move |c| {
                Box::pin(async move {
                    let asset = a.as_deref();
                    // A repository of another workspace is refused here, before anything is counted.
                    let claims = match assurance_view::newest_of(c, [&w, &p], asset).await? {
                        Ok(read) => read,
                        Err(refusal) => return Ok(Err(refusal)),
                    };
                    let [as_of, from] = moment(c, days).await?;
                    let since = format!("{from}T00:00:00Z");
                    let reach = reach(c, &w, [asset, None], [&since, "infinity"]).await?;
                    let ask = Ask {
                        workspace: &w,
                        counted: reach.counted,
                        days,
                    };
                    let mut assets = assessed(c, &w, asset).await?;
                    let assets_truncated = past(&mut assets, MAX_ASSETS);
                    let counted = claims.assets.iter().filter(|one| one.counted);
                    let (changes, looked) = changes(c, &ask, reach.left_out).await?;
                    let mut told = Posture {
                        contract: CONTRACT,
                        coverage: coverage::coverage(&assets, &as_of),
                        inventory: coverage::inventory(c, &ask).await?,
                        components: coverage::components(c, &ask).await?,
                        as_of,
                        days,
                        from,
                        asset_id: a.clone(),
                        assurance: counted.map(relied).collect(),
                        assurance_truncated: claims.counted_truncated,
                        assets_truncated,
                        changes,
                        followed: followed(c, &ask).await?,
                        scans: scans(c, &ask).await?,
                        advisories: advisories(c, &ask, claims.feed).await?,
                        open: Vec::new(),
                        first: Vec::new(),
                        assets,
                    };
                    // What takes the longer the more there is of it comes last, each part in the time that is left.
                    told.open = in_time(c, &ask, time).await?;
                    told.first = first(c, &ask, &told.open).await?;
                    if !looked.is_empty() {
                        time.give(c, 1).await?;
                        let moved = moved(c, &ask, &looked).await;
                        match found(c, moved).await? {
                            Some(moved) => told.changes.moved = moved,
                            None => told.changes.moved_truncated = true,
                        }
                    }
                    Ok(Ok(told))
                })
            },
        )
        .await
    }
}
