//! What the records of the period say: scans, pushes, advisories, and answers
//! about earlier results. Each is counted as it was written down, and by when.

use sqlx::Row;

use super::{Advised, AdvisedAt, Answered, Ask, Ended, Learned, ScanReason, ScanTimes};
use crate::period::{bucket_of, entry, within};
use crate::posture::{ADVISED, NAMES_NONE, Said};
use crate::watch::EVENT_DAYS;

/// How many reasons are told, the most frequent.
pub const MOST_REASONS: i64 = 20;
const TIME: &str = "'YYYY-MM-DD\"T\"HH24:MI:SS\"Z\"'";

/// The seconds from one instant to another. A part of one counts as a whole.
fn seconds(from: &str, to: &str) -> String {
    format!("ceil(extract(epoch FROM {to} - {from}))::int8")
}

/// The least of these values that so great a part of them does not pass.
fn at_most(part: &str, value: &str) -> String {
    format!("percentile_disc({part}) WITHIN GROUP (ORDER BY {value})")
}

/// What a table holds of each counted repository, of its rows `t` those asked
/// for. Each is looked up by its repository. Joined, the database could choose
/// an index that has no repository in it, and go through the rows of every
/// workspace.
fn of_each(table: &str, rows: &str, asked: &str) -> String {
    format!(
        "counted CROSS JOIN LATERAL (SELECT * FROM {table} t WHERE t.workspace_id = $1::uuid AND t.asset_id = counted.asset_id AND {asked} OFFSET 0) {rows}"
    )
}

#[derive(Default)]
pub(super) struct Scans {
    pub(super) ended: Vec<Ended>,
    pub(super) reasons: Vec<ScanReason>,
    pub(super) times: ScanTimes,
    pub(super) triggers: Vec<Said>,
}

pub(super) async fn scans(c: &mut sqlx::PgConnection, ask: &Ask<'_>) -> Result<Scans, sqlx::Error> {
    let statement = format!(
        ", ended AS MATERIALIZED (
            SELECT {n} AS n, s.state, s.failed_stage, s.reason, s.trigger, {waited} AS waited, {ran} AS ran
              FROM {of_each})
         SELECT 'ended' AS what, n, state AS said, NULL::text AS stage, NULL::text AS reason, count(*) AS count,
                NULL::int8 AS wait_p50, NULL::int8 AS wait_p95, NULL::int8 AS run_p50, NULL::int8 AS run_p95 FROM ended GROUP BY 2, 3
          UNION ALL
         (SELECT 'reason', NULL, state, failed_stage, reason, count(*), NULL, NULL, NULL, NULL FROM ended WHERE state <> 'succeeded'
           GROUP BY 3, 4, 5 ORDER BY 6 DESC, 3, 4, 5 LIMIT {MOST_REASONS})
          UNION ALL
         SELECT 'trigger', NULL, trigger, NULL, NULL, count(*), NULL, NULL, NULL, NULL FROM ended GROUP BY 3
          UNION ALL
         SELECT 'times', NULL, NULL, NULL, NULL, count(*), {}, {}, {}, {} FROM ended WHERE state = 'succeeded'
          ORDER BY 1, 6 DESC, 3, 4, 5",
        at_most("0.5", "waited"),
        at_most("0.95", "waited"),
        at_most("0.5", "ran"),
        at_most("0.95", "ran"),
        n = bucket_of("s.finished_at"),
        of_each = of_each("nv_code_scans", "s", &within("t.finished_at")),
        waited = seconds("s.requested_at", "s.started_at"),
        ran = seconds("s.started_at", "s.finished_at"),
    );
    let mut told = Scans {
        ended: ask.period.each(Ended::default()),
        ..Scans::default()
    };
    for row in ask.rows(c, &statement).await? {
        let count: i64 = row.try_get("count")?;
        let said = || row.try_get::<String, _>("said");
        match row.try_get::<&str, _>("what")? {
            "ended" => {
                let Some(ended) = entry(&mut told.ended, &row)? else {
                    continue;
                };
                match said()?.as_str() {
                    "succeeded" => ended.succeeded = count,
                    "failed" => ended.failed = count,
                    "cancelled" => ended.cancelled = count,
                    _ => ended.fenced = count,
                }
            }
            "reason" => told.reasons.push(ScanReason {
                state: said()?,
                stage: row.try_get("stage")?,
                reason: row.try_get("reason")?,
                count,
            }),
            "trigger" => told.triggers.push(Said {
                what: said()?,
                count,
            }),
            _ => {
                told.times = ScanTimes {
                    count,
                    wait_p50: row.try_get("wait_p50")?,
                    wait_p95: row.try_get("wait_p95")?,
                    run_p50: row.try_get("run_p50")?,
                    run_p95: row.try_get("run_p95")?,
                }
            }
        }
    }
    Ok(told)
}

/// What was learned of the branches that are followed, by when it was received.
/// A push names a commit, and the look that answered it says, by its scan,
/// where the branch was by then. None where nothing of the period is kept.
pub(super) async fn learned(
    c: &mut sqlx::PgConnection,
    ask: &Ask<'_>,
) -> Result<Option<Learned>, sqlx::Error> {
    let statement = format!(
        ", kept AS MATERIALIZED (SELECT now() - {EVENT_DAYS} * interval '1 day' AS since), came AS MATERIALIZED (
            SELECT e.source, {lag} AS lag, e.after_sha <> (SELECT s.commit_sha FROM nv_code_scans s WHERE s.scan_id = e.scan_id AND s.workspace_id = $1::uuid) AS superseded FROM {of_each} WHERE {within})
         SELECT (SELECT k.since >= p.until FROM kept k, period p) AS none, (SELECT CASE WHEN k.since > p.since THEN to_char(k.since AT TIME ZONE 'UTC', {TIME}) END FROM kept k, period p) AS kept_from,
                count(*) FILTER (WHERE m.source = 'delivery') AS pushes, count(*) FILTER (WHERE m.source = 'look') AS found,
                count(*) FILTER (WHERE m.source = 'delivery' AND m.superseded) AS superseded,
                {} FILTER (WHERE m.source = 'delivery') AS lag_p50, {} FILTER (WHERE m.source = 'delivery') AS lag_p95 FROM came m",
        at_most("0.5", "m.lag"),
        at_most("0.95", "m.lag"),
        lag = seconds("e.received_at", "e.settled_at"),
        // There is an index of when each of all workspaces was received. So the period is looked at once those of a repository are there.
        of_each = of_each("nv_asset_events", "e", "true"),
        within = within("e.received_at"),
    );
    let rows = ask.rows(c, &statement).await?;
    let row = rows.first().ok_or(sqlx::Error::RowNotFound)?;
    if row.try_get("none")? {
        return Ok(None);
    }
    Ok(Some(Learned {
        kept_from: row.try_get("kept_from")?,
        pushes: row.try_get("pushes")?,
        found: row.try_get("found")?,
        superseded: row.try_get("superseded")?,
        lag_p50: row.try_get("lag_p50")?,
        lag_p95: row.try_get("lag_p95")?,
    }))
}

/// The advisories of each bucket, and since when any are known of.
///
/// A match is written down when it is judged so first, and says when it ended.
/// When a repository was first judged is kept only where that found something.
/// So nothing is known before the first match there was, or before the last
/// judgement of one of which nothing ever was found.
pub(super) async fn advisories(
    c: &mut sqlx::PgConnection,
    ask: &Ask<'_>,
) -> Result<(Vec<Option<AdvisedAt>>, Option<String>), sqlx::Error> {
    let statement = format!(
        ", {ADVISED}, matched AS MATERIALIZED (
            SELECT o.advisory_id, o.state = 'affected' AS affected, GREATEST({began}, 1) AS first, COALESCE({ended} - 1, (SELECT cardinality(edges) - 1 FROM period)) AS last, o.since
              FROM {matches}
         ), known AS MATERIALIZED (
            SELECT LEAST((SELECT min(m.since) FROM matched m), (SELECT min(j.judged_at) FROM {judged})) AS since
         ), named AS (
            SELECT g.n, m.advisory_id, bool_or(m.affected) AS affected FROM matched m CROSS JOIN LATERAL generate_series(m.first, m.last) AS g(n) GROUP BY 1, 2)
         SELECT 1 AS what, {since} AS n, to_char(k.since AT TIME ZONE 'UTC', {TIME}) AS said, NULL::int4 AS place, NULL::int8 AS count, NULL::int8 AS possible FROM known k
          UNION ALL
         SELECT 2, n.n, a.severity, array_position(ARRAY['critical', 'high', 'moderate', 'low'], a.severity), count(*) FILTER (WHERE n.affected), count(*) FILTER (WHERE NOT n.affected)
           FROM named n CROSS JOIN LATERAL (SELECT t.severity FROM nv_workspace_advisories t WHERE t.workspace_id = $1::uuid AND t.advisory_id = n.advisory_id OFFSET 0) a GROUP BY 2, 3
          UNION ALL
         SELECT 3, {each_began}, NULL, NULL, count(*), NULL FROM each WHERE {in_began} GROUP BY 2
          UNION ALL
         SELECT 4, {each_ended}, NULL, NULL, count(*), NULL
           FROM each CROSS JOIN LATERAL (SELECT t.advisory_id, t.withdrawn FROM nv_workspace_advisories t WHERE t.workspace_id = $1::uuid AND t.advisory_id = each.advisory_id OFFSET 0) a
          WHERE {NAMES_NONE} AND {in_ended} GROUP BY 2
          ORDER BY what, n, place NULLS LAST",
        matches = of_each("nv_asset_advisories", "o", "true"),
        judged = of_each("nv_asset_advisory_judgements", "j", "true"),
        began = bucket_of("o.since"),
        ended = bucket_of("o.ended_at"),
        since = bucket_of("k.since"),
        each_began = bucket_of("each.since"),
        in_began = within("each.since"),
        each_ended = bucket_of("each.ended_at"),
        in_ended = within("each.ended_at"),
    );
    let mut at = ask.period.each(Some(AdvisedAt::default()));
    let mut from = None;
    for row in ask.rows(c, &statement).await? {
        let what: i32 = row.try_get("what")?;
        if what == 1 {
            from = row.try_get("said")?;
            // The bucket that this is in is told of from then on, and what is before it is not known.
            let first = row.try_get::<Option<i32>, _>("n")?.unwrap_or(i32::MAX);
            let before = usize::try_from(first).map_or(0, |first| first.saturating_sub(1));
            at.iter_mut().take(before).for_each(|entry| *entry = None);
            continue;
        }
        let Some(of) = entry(&mut at, &row)?.and_then(Option::as_mut) else {
            continue;
        };
        let count = row.try_get("count")?;
        match what {
            2 => of.counts.push(Advised {
                severity: row.try_get("said")?,
                affected: count,
                possible: row.try_get("possible")?,
            }),
            3 => of.began = count,
            _ => of.ended = count,
        }
    }
    Ok((at, from))
}

/// The answers about earlier results. What a review changed is counted in the
/// activity, as it was recorded. A policy is taken back for the workspace, and
/// is counted where one of these repositories has a record that was made by it.
/// `IS TRUE` has the database look each record's repository up in a list. It
/// joined the two otherwise, and went through all of one for each of the other.
pub(super) async fn assurance(
    c: &mut sqlx::PgConnection,
    ask: &Ask<'_>,
) -> Result<Vec<Answered>, sqlx::Error> {
    let statement = format!(
        " SELECT 'changed' AS what, {audited} AS n, sum(a.claims_recalled)::int8 AS count, sum(a.claims_restored)::int8 AS one, NULL::int8 AS other FROM nv_asset_audit a
           WHERE a.workspace_id = $1::uuid AND {in_audit} AND a.claims_changed IS NOT NULL AND (a.asset_id IN (SELECT counted.asset_id FROM counted)) IS TRUE GROUP BY 2
          UNION ALL
         SELECT 'revoked', {revoked}, count(*), NULL, NULL FROM nv_assurance_revocations v WHERE v.workspace_id = $1::uuid AND {in_revoked} AND EXISTS (
                SELECT 1 FROM {records}) GROUP BY 2
          UNION ALL
         SELECT 'written', {written}, count(*), count(*) FILTER (WHERE k.recorded AND k.signed), count(*) FILTER (WHERE k.recorded AND NOT k.signed) FROM {changes}
          CROSS JOIN LATERAL (SELECT t.record_id IS NOT NULL AS recorded, t.signed FROM nv_assurance_claims t WHERE t.workspace_id = $1::uuid AND t.claim_id = h.claim_id OFFSET 0) k
          GROUP BY 2",
        audited = bucket_of("a.at"),
        in_audit = within("a.at"),
        revoked = bucket_of("v.revoked_at"),
        in_revoked = within("v.revoked_at"),
        records = of_each(
            "nv_assurance_records",
            "p",
            "t.policy_id = v.policy_id AND t.policy_version = v.policy_version",
        ),
        written = bucket_of("h.at"),
        changes = of_each("nv_assurance_changes", "h", &within("t.at")),
    );
    let mut at = ask.period.each(Answered::default());
    for row in ask.rows(c, &statement).await? {
        let Some(of) = entry(&mut at, &row)? else {
            continue;
        };
        let count = row.try_get("count")?;
        match row.try_get::<&str, _>("what")? {
            "changed" => (of.recalled, of.restored) = (count, row.try_get("one")?),
            "revoked" => of.revoked = count,
            _ => {
                of.written = count;
                of.signed = row.try_get("one")?;
                of.stated = row.try_get("other")?;
            }
        }
    }
    Ok(at)
}
