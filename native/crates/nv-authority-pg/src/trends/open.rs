//! What was open at the end of each bucket, and as the period began.
//!
//! A result is in force until the repository's next one, so most moments share
//! theirs with the moment after. Each result is read once, with the first and
//! the last moment that it was in force at, and is counted at all of those.
//! What decisions held aside is then taken off by going through the decisions,
//! which are few, and not through the findings again.

use std::collections::BTreeMap;

use sqlx::Row;

use super::{Ask, Open, OpenAt, OpenSame};

/// How much may be looked at for all of the moments, the latest first: the
/// result in force of each repository at each, every finding of those results
/// once, and each that a decision held aside in one. A moment with more than
/// that behind it is not told.
pub const MOST_LOOKED: i64 = 100_000;

/// The moments (`moment`), the first being the period's beginning, with whether
/// each is told and how many repositories had a result by then; and what is
/// counted from one moment to another, less what was held aside there.
///
/// `until` is where a moment's bucket ends, and `at` when that is still to come
/// the clock: a decision runs out by the clock. `same` are the repositories
/// that had a result as the period began. `OFFSET 0` keeps a look at one result
/// or at one repository's decisions what it is, as in [`crate::posture`]: where
/// the database joined lists that it had made itself, it misjudged how long
/// they were, and went through one for each line of the other.
fn statement() -> String {
    format!(
        ", moment AS MATERIALIZED (
            SELECT (e.n - 1)::int4 AS n, e.until, LEAST(e.until, now()) AS at, count(*) OVER (ORDER BY e.n DESC) * (SELECT count(*) FROM counted) AS looks
              FROM period, unnest(period.edges) WITH ORDINALITY AS e(until, n)
         ), held AS MATERIALIZED (
            SELECT m.n, c.asset_id, s.scan_id
              FROM moment m CROSS JOIN counted c CROSS JOIN LATERAL (
                   SELECT o.scan_id FROM nv_code_scans o WHERE o.workspace_id = $1::uuid AND o.asset_id = c.asset_id AND o.state = 'succeeded' AND o.finished_at < m.until
                    ORDER BY o.finished_at DESC, o.scan_id LIMIT 1) s
             WHERE m.looks <= {MOST_LOOKED}
         ), force AS MATERIALIZED (
            SELECT h.asset_id, h.scan_id, min(h.n) AS first, max(h.n) AS last, min(min(h.n)) OVER (PARTITION BY h.asset_id) = 0 AS same FROM held h GROUP BY 1, 2
         ), aside AS MATERIALIZED (
            SELECT r.scan_id, p.same, d.finding_id, greatest(r.first, w.first) AS first, least(r.last, w.last) AS last
              FROM (SELECT f.asset_id, f.same, array_agg(f.scan_id) AS scans, array_agg(f.first) AS firsts, array_agg(f.last) AS lasts FROM force f GROUP BY 1, 2) p
             CROSS JOIN LATERAL (
                   SELECT o.finding_id, o.disposition, o.decided_at, o.expires_at, lead(o.decided_at) OVER (PARTITION BY o.finding_id ORDER BY o.decided_at, o.decision_id) AS next_at
                     FROM nv_code_finding_decisions o WHERE o.workspace_id = $1::uuid AND o.asset_id = p.asset_id OFFSET 0) d
             CROSS JOIN LATERAL (
                   SELECT min(m.n) AS first, max(m.n) AS last FROM moment m
                    WHERE d.decided_at < m.until AND (d.next_at IS NULL OR d.next_at >= m.until) AND (d.expires_at IS NULL OR d.expires_at > m.at)) w
             CROSS JOIN LATERAL unnest(p.scans, p.firsts, p.lasts) AS r(scan_id, first, last)
             WHERE d.disposition <> 'open' AND r.first <= w.last AND r.last >= w.first
         ), told AS MATERIALIZED (
            SELECT m.n, m.looks + COALESCE(sum(s.looks) OVER (ORDER BY m.n DESC), 0) <= {MOST_LOOKED} AS told
              FROM moment m LEFT JOIN (
                   SELECT l.n, sum(l.looks) AS looks FROM (
                          SELECT f.last AS n, (SELECT s.finding_count FROM nv_code_scans s WHERE s.scan_id = f.scan_id AND s.workspace_id = $1::uuid) AS looks FROM force f
                           UNION ALL SELECT a.last, 1 FROM aside a) l GROUP BY 1) s USING (n))
         SELECT 'moment' AS what, t.n AS first, t.n AS last, t.told AS same, NULL::text AS severity, NULL::text AS verdict, COALESCE(h.count, 0) AS count
           FROM told t LEFT JOIN (SELECT held.n, count(*) AS count FROM held GROUP BY 1) h USING (n)
          UNION ALL
         SELECT 'found', greatest(r.first, t.since), r.last, r.same, f.severity, f.verdict, sum(f.count)::int8
           FROM force r CROSS JOIN (SELECT min(told.n) AS since FROM told WHERE told.told) t
          CROSS JOIN LATERAL (SELECT i.severity, i.verdict, count(*) AS count FROM nv_code_scan_findings i WHERE i.scan_id = r.scan_id GROUP BY 1, 2) f
          WHERE r.last >= t.since GROUP BY 2, 3, 4, 5, 6
          UNION ALL
         SELECT 'aside', greatest(r.first, t.since), r.last, r.same, f.severity, f.verdict, -count(*)
           FROM aside r CROSS JOIN (SELECT min(told.n) AS since FROM told WHERE told.told) t
          CROSS JOIN LATERAL (SELECT i.severity, i.verdict FROM nv_code_scan_findings i WHERE i.scan_id = r.scan_id AND i.finding_id = r.finding_id OFFSET 0) f
          WHERE r.last >= t.since GROUP BY 2, 3, 4, 5, 6"
    )
}

/// How many findings there are of each severity and verdict.
type Counts = BTreeMap<[String; 2], i64>;

#[derive(Clone, Default)]
struct Moment {
    told: bool,
    with_result: i64,
    counts: Counts,
}

/// All that there are any of, in the order of their names.
fn open(counts: Counts) -> Vec<Open> {
    let any = counts.into_iter().filter(|(_, count)| *count > 0);
    let open = any.map(|([severity, verdict], count)| Open {
        severity,
        verdict,
        count,
    });
    open.collect()
}

fn add(counts: &mut Counts, of: &[String; 2], more: i64) {
    let count = counts.entry(of.clone()).or_default();
    *count = count.saturating_add(more);
}

pub(super) struct Opened {
    pub(super) with_result: i64,
    pub(super) open: Vec<Option<OpenAt>>,
    pub(super) cut: bool,
    pub(super) same: Option<OpenSame>,
}

pub(super) async fn read(c: &mut sqlx::PgConnection, ask: &Ask<'_>) -> Result<Opened, sqlx::Error> {
    let mut moments = vec![Moment::default(); ask.period.edges.len()];
    let mut same = Counts::new();
    let latest = moments.len().saturating_sub(1);
    for row in ask.rows(c, &statement()).await? {
        let place = |of| row.try_get::<i32, _>(of).map(usize::try_from);
        let (Ok(first), Ok(last)) = (place("first")?, place("last")?) else {
            continue;
        };
        let count: i64 = row.try_get("count")?;
        let yes: bool = row.try_get("same")?;
        let of = moments.get_mut(first..=last).unwrap_or_default();
        if row.try_get::<&str, _>("what")? == "moment" {
            for moment in of {
                (moment.told, moment.with_result) = (yes, count);
            }
            continue;
        }
        let kind = [row.try_get("severity")?, row.try_get("verdict")?];
        for moment in of {
            add(&mut moment.counts, &kind, count);
        }
        if yes && last == latest {
            add(&mut same, &kind, count);
        }
    }
    let cut = moments.iter().any(|moment| !moment.told);
    let mut moments = moments.into_iter();
    let began = moments.next().unwrap_or_default();
    let ends: Vec<Moment> = moments.collect();
    let now = ends.last().filter(|moment| moment.told && began.told);
    Ok(Opened {
        with_result: ends.last().map_or(0, |moment| moment.with_result),
        cut,
        same: now.is_some().then(|| OpenSame {
            repositories: began.with_result,
            then: open(began.counts),
            now: open(same),
        }),
        open: ends
            .into_iter()
            .map(|moment| {
                moment.told.then(|| OpenAt {
                    with_result: moment.with_result,
                    counts: open(moment.counts),
                })
            })
            .collect(),
    })
}
