//! What the results of the period changed, against those of as many days before
//! it, and how long the findings were there that went.
//!
//! Most results find what the one before them found, and say so, also where the
//! two cannot be compared. So the history of a repository is a few results that
//! have others than the one before, its turns, each of which holds until the
//! next. Those alone are read, once, and what became of a finding is which of
//! them in a row have it: where a run begins it is new or back, and where it
//! ends it is gone. Whether one was ever there before is then known without
//! looking for it in every result, as [`crate::posture`] has to.
//!
//! **Only between two results that can be compared.** A run that begins with a
//! result that cannot be compared with the one before it has no beginning that
//! is known, and one that ends at such a result has no end. Neither is told. So
//! what a scan did not find that read a part, or by other rules, is never told
//! as gone, nor as how long something was there.

use std::collections::BTreeMap;

use sqlx::Row;

use super::{Ask, Changed, ChangesSame, Lasting, Moved, MovedSame};
use crate::period::{bucket_of, entry, within};
use crate::scans::changed as kept;

/// How many results the histories of the repositories may have together, for
/// each says beside its coverage what it changed; and how many findings those of
/// them may hold that changed something. The repositories with the least of it
/// are looked through first, and each of them whole. So many of both take about
/// seven tenths of a second of a processor.
pub const MOST_RESULTS: i64 = 25_000;
pub const MOST_FOUND: i64 = 100_000;

/// The results of each repository to the end of the period, in one line for
/// each repository (`story`): of each result its scan, when it was finished,
/// whether it can be compared with the one before it and whether it says that
/// there was none, in their order; and which of them have other findings than
/// the one before, or do not say so (`turns`).
///
/// Each repository is looked through by itself. Where the database was given
/// all of them to sort and to join, it misjudged how many lines there would be,
/// and one step of it took a thousand times as long. What a result says of
/// itself is opened once: it says a great deal else, and is read whole each
/// time that something is taken from it.
fn story() -> String {
    format!(
        ", sized AS MATERIALIZED (
            SELECT c.asset_id, (SELECT count(*) FROM nv_code_scans o WHERE o.workspace_id = $1::uuid AND o.asset_id = c.asset_id AND o.state = 'succeeded'
                                                                       AND o.finished_at < (SELECT until FROM period)) AS results FROM counted c
         ), near AS MATERIALIZED (
            SELECT s.asset_id FROM (SELECT z.*, sum(z.results) OVER (ORDER BY z.results, z.asset_id) AS so_far FROM sized z) s WHERE s.so_far <= {MOST_RESULTS}
         ), story AS MATERIALIZED (
            SELECT h.*, h.now AND h.earlier AS twice, sum(h.held) OVER (ORDER BY h.held, near.asset_id) <= {MOST_FOUND} AS looked
              FROM near CROSS JOIN LATERAL (
                   SELECT array_agg(r.scan_id ORDER BY r.finished_at, r.scan_id DESC) AS ids, array_agg(r.finished_at ORDER BY r.finished_at, r.scan_id DESC) AS ats,
                          array_agg(r.alike ORDER BY r.finished_at, r.scan_id DESC) AS alikes, array_agg(r.is_first ORDER BY r.finished_at, r.scan_id DESC) AS firsts,
                          array_agg(r.place ORDER BY r.finished_at, r.scan_id DESC) FILTER (WHERE r.turns) AS turns, COALESCE(sum(r.finding_count) FILTER (WHERE r.turns), 0) AS held,
                          bool_or(r.alike AND r.turns AND {period}) AS moved, bool_or(r.alike AND {period}) AS now,
                          bool_or(r.alike AND r.finished_at >= (SELECT since FROM earlier) AND r.finished_at < (SELECT since FROM period)) AS earlier
                     FROM (SELECT s.scan_id, s.finished_at, s.finding_count, c.change IS NOT NULL AND c.change ->> 'since' IS NULL AS is_first, a.alike, row_number() OVER w AS place,
                                  row_number() OVER w = 1 OR c.change ->> 'since' IS NULL OR (c.change ->> 'added')::int8 + (c.change ->> 'gone')::int8 > 0 AS turns
                             FROM nv_code_scans s CROSS JOIN LATERAL (SELECT {change} AS change OFFSET 0) c
                            CROSS JOIN LATERAL (SELECT COALESCE((c.change ->> 'alike')::boolean, false) AS alike OFFSET 0) a
                            WHERE s.workspace_id = $1::uuid AND s.asset_id = near.asset_id AND s.state = 'succeeded' AND s.finished_at < (SELECT until FROM period)
                           WINDOW w AS (ORDER BY s.finished_at, s.scan_id DESC)) r) h)",
        change = kept("s"),
        period = within("r.finished_at"),
    )
}

/// Of each finding its runs of turns (`run`): when one began and whether that
/// can be told, the result that no longer had it and whether that can be told,
/// and the last that did. And what came and went in the period and in the one
/// before it (`rated`, whose bucket is 0 there), with what the result said of
/// the finding which had it: the first of the run, or the last.
fn runs() -> String {
    format!(
        ", run AS MATERIALIZED (
            SELECT s.twice, r.finding_id, r.again, s.ids[s.turns[r.first]] AS first_id, s.ats[s.turns[r.first]] AS began_at, s.alikes[s.turns[r.first]] AS known,
                   s.ids[s.turns[r.last + 1] - 1] AS last_id, s.ats[s.turns[r.last + 1]] AS gone_at, s.alikes[s.turns[r.last + 1]] AS gone, s.ids[cardinality(s.ids)] AS latest_id
              FROM story s CROSS JOIN LATERAL (
                   SELECT g.finding_id, min(g.place) AS first, max(g.place) AS last, min(min(g.place)) OVER (PARTITION BY g.finding_id) < min(g.place) AS again
                     FROM (SELECT f.finding_id, p.place, p.place - row_number() OVER (PARTITION BY f.finding_id ORDER BY p.place) AS run
                             FROM (SELECT s.ids[t.turn] AS scan_id, t.place FROM unnest(s.turns) WITH ORDINALITY AS t(turn, place) OFFSET 0) p
                            CROSS JOIN LATERAL (SELECT i.finding_id COLLATE \"C\" AS finding_id FROM nv_code_scan_findings i WHERE i.scan_id = p.scan_id OFFSET 0) f) g
                    GROUP BY g.finding_id, g.run) r
             WHERE s.looked
         ), rated AS MATERIALIZED (
            SELECT m.twice, m.how, m.hours, {n} AS n, f.severity, f.verdict
              FROM (SELECT r.twice, r.finding_id, r.first_id AS scan_id, r.began_at AS at, CASE WHEN r.again THEN 'back' ELSE 'new' END AS how, NULL::int8 AS hours FROM run r WHERE r.known
                     UNION ALL
                    SELECT r.twice, r.finding_id, r.last_id, r.gone_at, 'gone', CASE WHEN r.known THEN ceil(extract(epoch FROM r.gone_at - r.began_at) / 3600)::int8 END
                      FROM run r WHERE r.gone) m
             CROSS JOIN LATERAL (SELECT i.severity, i.verdict FROM nv_code_scan_findings i WHERE i.scan_id = m.scan_id AND i.finding_id = m.finding_id COLLATE \"default\" OFFSET 0) f
             WHERE m.at >= (SELECT since FROM earlier))",
        n = bucket_of("m.at"),
    )
}

/// All that is told of it, by `what` a row is of. A result that says nothing of
/// what it changed is in the counts of results and in no other.
fn statement() -> String {
    format!(
        "{story}{runs}
         SELECT 'results' AS what, {n} AS n, NULL::text AS severity, NULL::text AS verdict, NULL::text AS how, count(*) AS count,
                count(*) FILTER (WHERE r.alike) AS one, count(*) FILTER (WHERE r.is_first) AS other
           FROM story s CROSS JOIN LATERAL unnest(s.ats, s.alikes, s.firsts) AS r(at, alike, is_first) WHERE {results} GROUP BY 2
          UNION ALL
         SELECT 'moved', r.n, r.severity, r.verdict, r.how, count(*), NULL, NULL FROM rated r WHERE r.n > 0 GROUP BY 2, 3, 4, 5
          UNION ALL
         SELECT CASE WHEN r.n > 0 THEN 'now' ELSE 'then' END, NULL, r.severity, NULL, r.how, count(*), NULL, NULL FROM rated r WHERE r.twice GROUP BY 1, 3, 5
          UNION ALL
         SELECT 'twice', NULL, NULL, NULL, NULL, count(*), NULL, NULL FROM story s WHERE s.twice
          UNION ALL
         SELECT 'lasted', NULL, r.severity, NULL, NULL, count(*), percentile_disc(0.5) WITHIN GROUP (ORDER BY r.hours), percentile_disc(0.9) WITHIN GROUP (ORDER BY r.hours)
           FROM rated r WHERE r.n > 0 AND r.hours IS NOT NULL GROUP BY 3
          UNION ALL
         SELECT 'there', NULL, f.severity, NULL, NULL, count(*), NULL, NULL
           FROM run r CROSS JOIN LATERAL (SELECT i.severity FROM nv_code_scan_findings i WHERE i.scan_id = r.latest_id AND i.finding_id = r.finding_id COLLATE \"default\" OFFSET 0) f
          WHERE r.gone_at IS NULL AND r.known GROUP BY 3
          UNION ALL
         SELECT 'left', NULL, NULL, NULL, NULL, count(*), count(*) FILTER (WHERE x.moved), NULL
           FROM (SELECT true AS moved FROM sized z WHERE z.results > 0 AND z.asset_id NOT IN (SELECT near.asset_id FROM near)
                  UNION ALL SELECT s.moved FROM story s WHERE NOT s.looked) x
          ORDER BY 1, 2, 3, 4, 5",
        story = story(),
        runs = runs(),
        n = bucket_of("r.at"),
        results = within("r.at"),
    )
}

pub(super) struct Story {
    pub(super) changes: Vec<Changed>,
    pub(super) changes_cut: bool,
    pub(super) same: Option<ChangesSame>,
    pub(super) lasting: Vec<Lasting>,
    pub(super) lasting_cut: bool,
}

pub(super) async fn read(c: &mut sqlx::PgConnection, ask: &Ask<'_>) -> Result<Story, sqlx::Error> {
    let mut changes = ask.period.each(Changed::default());
    let (mut repositories, mut then, mut now) = (0, Vec::new(), Vec::new());
    let (mut left, mut left_changed) = (0_i64, 0_i64);
    let mut lasting: BTreeMap<String, Lasting> = BTreeMap::new();
    for row in ask.rows(c, &statement()).await? {
        let count: i64 = row.try_get("count")?;
        let severity = || row.try_get::<String, _>("severity");
        match row.try_get::<&str, _>("what")? {
            "results" => {
                if let Some(of) = entry(&mut changes, &row)? {
                    of.results = count;
                    of.compared = row.try_get("one")?;
                    of.first = row.try_get("other")?;
                }
            }
            "moved" => {
                if let Some(of) = entry(&mut changes, &row)? {
                    of.moved.push(Moved {
                        severity: severity()?,
                        verdict: row.try_get("verdict")?,
                        how: row.try_get("how")?,
                        count,
                    });
                }
            }
            what @ ("then" | "now") => {
                let moved = MovedSame {
                    severity: severity()?,
                    how: row.try_get("how")?,
                    count,
                };
                if what == "now" { &mut now } else { &mut then }.push(moved);
            }
            "twice" => repositories = count,
            "left" => (left, left_changed) = (count, row.try_get("one")?),
            what => {
                let severity = severity()?;
                let of = lasting.entry(severity.clone()).or_insert(Lasting {
                    severity,
                    count: 0,
                    p50_hours: None,
                    p90_hours: None,
                    open: 0,
                });
                if what == "there" {
                    of.open = count;
                } else {
                    of.count = count;
                    of.p50_hours = row.try_get("one")?;
                    of.p90_hours = row.try_get("other")?;
                }
            }
        }
    }
    let same = (left == 0).then_some(ChangesSame {
        repositories,
        then,
        now,
    });
    Ok(Story {
        changes,
        changes_cut: left_changed > 0,
        same,
        lasting: lasting.into_values().collect(),
        lasting_cut: left > 0,
    })
}
