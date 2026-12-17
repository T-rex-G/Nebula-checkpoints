//! Findings across an asset's scans, and what its owner decided about them
//! (NX-6, migration 042).
//!
//! A finding is known by Uranus's fingerprint, which does not move with the
//! commit: the same weakness at a later commit is the same finding. The
//! latest succeeded scan of each asset is what is found now; the one before
//! it says whether a finding is new or persisting, and what it held that the
//! latest does not is resolved, unless the latest's coverage was incomplete,
//! in which case it was only not seen. Every succeeded scan that found it is
//! an occurrence, and the first says since when.
//!
//! A decision is the owner's: accepted as a risk until a day, a false
//! positive, or open again. Decisions are only added. The latest is the
//! disposition, and an accepted risk past its day reads as lapsed. Each one
//! is written under the owner's standing, held as a scan's admission holds
//! it (040): a suspension or removal that committed first refuses it, and
//! one that comes later waits for it.

use serde::Serialize;
use sqlx::Row;
use sqlx::postgres::PgRow;

use crate::assets::{AssetStore, Outcome, Refused, Scope};
use crate::scans::{Finding, finding_of, standing};

/// The most findings one read returns, across the workspace's assets.
pub const MAX_TRACKED: i64 = 5_000;
/// The most resolved findings one read returns.
pub const MAX_RESOLVED: i64 = 1_000;

/// What its owner decided about a finding, as it stands.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Disposition {
    /// `open`, `accepted_risk` or `false_positive`.
    pub state: String,
    pub reason: String,
    pub expires_at: Option<String>,
    pub decided_at: String,
    /// An accepted risk past its day: the finding is open again.
    pub lapsed: bool,
}

/// A finding of an asset's latest succeeded scan, with its history.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Tracked {
    #[serde(flatten)]
    pub finding: Finding,
    pub asset_id: String,
    pub full_name: String,
    pub scan_id: String,
    pub commit: String,
    /// The engine version and ruleset digest the latest scan ran under.
    pub engine_version: String,
    pub ruleset: String,
    /// When the first succeeded scan that found it finished.
    pub first_seen: String,
    /// How many succeeded scans of the asset found it.
    pub occurrences: i64,
    /// `new` (not in the scan before), `persisting`, or `first_scan` (no scan before).
    pub trend: String,
    pub disposition: Option<Disposition>,
}

/// A finding the scan before the latest held and the latest does not.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Resolved {
    pub finding_id: String,
    pub rule_id: String,
    pub severity: String,
    pub title: String,
    pub path: Option<String>,
    pub asset_id: String,
    pub full_name: String,
    /// When the last scan that found it finished.
    pub last_seen: String,
    /// Whether the latest scan read the whole commit. If not, the finding was
    /// not seen, which is not the same as fixed.
    pub latest_complete: bool,
}

/// The workspace's findings as they stand.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Standing {
    pub tracked: Vec<Tracked>,
    pub resolved: Vec<Resolved>,
    /// How many assets have a succeeded scan: the denominator of "found now".
    pub assets_scanned: i64,
    /// More findings stand than the first [`MAX_TRACKED`], most severe first, returned here.
    pub tracked_truncated: bool,
    /// More were resolved than the first [`MAX_RESOLVED`] returned here.
    pub resolved_truncated: bool,
}

/// One decision, as recorded.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Decision {
    pub decision_id: String,
    pub asset_id: String,
    pub finding_id: String,
    pub disposition: String,
    pub reason: String,
    pub expires_at: Option<String>,
    pub decided_at: String,
    /// Whether the principal reading it made it.
    pub by_you: bool,
}

/// A decision an owner asks for. The control plane has checked its words.
#[derive(Debug, Clone, Copy)]
pub struct Decide<'a> {
    pub asset_id: &'a str,
    pub finding_id: &'a str,
    pub disposition: &'a str,
    pub reason: &'a str,
    /// The last day an accepted risk stands (`YYYY-MM-DD`, UTC): it lapses
    /// when the day ends. For an accepted risk only.
    pub expires_at: Option<&'a str>,
    pub idempotency_key: &'a str,
}

const TIME: &str = "'YYYY-MM-DD\"T\"HH24:MI:SS\"Z\"'";

/// The latest and the previous succeeded scan of each asset (of one asset
/// when `$2` names it), and each finding's latest decision.
const SCOPES: &str = "WITH latest AS (
        SELECT DISTINCT ON (s.asset_id) s.scan_id, s.asset_id, s.commit_sha, s.finished_at,
               COALESCE((s.coverage ->> 'complete')::boolean, false) AS complete
          FROM nv_code_scans s
         WHERE s.workspace_id = $1::uuid AND s.state = 'succeeded' AND ($2::uuid IS NULL OR s.asset_id = $2::uuid)
         ORDER BY s.asset_id, s.finished_at DESC, s.scan_id
     ), previous AS (
        SELECT DISTINCT ON (s.asset_id) s.scan_id, s.asset_id, s.finished_at
          FROM nv_code_scans s JOIN latest l ON l.asset_id = s.asset_id
         WHERE s.workspace_id = $1::uuid AND s.state = 'succeeded' AND s.scan_id <> l.scan_id AND s.finished_at <= l.finished_at
         ORDER BY s.asset_id, s.finished_at DESC, s.scan_id
     ), decided AS (
        SELECT DISTINCT ON (d.asset_id, d.finding_id) d.asset_id, d.finding_id, d.disposition, d.reason, d.expires_at, d.decided_at
          FROM nv_code_finding_decisions d
         WHERE d.workspace_id = $1::uuid AND ($2::uuid IS NULL OR d.asset_id = $2::uuid)
         ORDER BY d.asset_id, d.finding_id, d.decided_at DESC, d.decision_id DESC
     ) ";

fn decision_of(row: &PgRow) -> Result<Decision, sqlx::Error> {
    Ok(Decision {
        decision_id: row.try_get("decision_id")?,
        asset_id: row.try_get("asset_id")?,
        finding_id: row.try_get("finding_id")?,
        disposition: row.try_get("disposition")?,
        reason: row.try_get("reason")?,
        expires_at: row.try_get("expires_text")?,
        decided_at: row.try_get("decided_text")?,
        by_you: row.try_get("by_you")?,
    })
}

fn decisions_query(filter: &str) -> String {
    format!(
        "SELECT d.decision_id::text AS decision_id, d.asset_id::text AS asset_id, d.finding_id, d.disposition, d.reason,
                to_char(d.expires_at AT TIME ZONE 'UTC', {TIME}) AS expires_text,
                to_char(d.decided_at AT TIME ZONE 'UTC', {TIME}) AS decided_text,
                d.decided_by = $2::uuid AS by_you
           FROM nv_code_finding_decisions d
          WHERE d.workspace_id = $1::uuid AND {filter}"
    )
}

fn tracked_of(row: &PgRow) -> Result<Tracked, sqlx::Error> {
    let state: Option<String> = row.try_get("disposition")?;
    let disposition = match state {
        Some(state) => Some(Disposition {
            state,
            reason: row.try_get("decided_reason")?,
            expires_at: row.try_get("expires_text")?,
            decided_at: row.try_get("decided_text")?,
            lapsed: row.try_get("lapsed")?,
        }),
        None => None,
    };
    Ok(Tracked {
        finding: finding_of(row)?,
        asset_id: row.try_get("asset_id")?,
        full_name: row.try_get("full_name")?,
        scan_id: row.try_get("scan_id")?,
        commit: row.try_get("commit_sha")?,
        engine_version: row.try_get("engine_version")?,
        ruleset: row.try_get("ruleset")?,
        first_seen: row.try_get("first_seen")?,
        occurrences: row.try_get("occurrences")?,
        trend: row.try_get("trend")?,
        disposition,
    })
}

fn resolved_of(row: &PgRow) -> Result<Resolved, sqlx::Error> {
    Ok(Resolved {
        finding_id: row.try_get("finding_id")?,
        rule_id: row.try_get("rule_id")?,
        severity: row.try_get("severity")?,
        title: row.try_get("title")?,
        path: row.try_get("path")?,
        asset_id: row.try_get("asset_id")?,
        full_name: row.try_get("full_name")?,
        last_seen: row.try_get("last_seen")?,
        latest_complete: row.try_get("complete")?,
    })
}

async fn by_key(
    c: &mut sqlx::PgConnection,
    workspace: &str,
    principal: &str,
    key: &str,
) -> Result<Option<Decision>, sqlx::Error> {
    sqlx::query(sqlx::AssertSqlSafe(decisions_query(
        "d.idempotency_key = $3",
    )))
    .bind(workspace)
    .bind(principal)
    .bind(key)
    .fetch_optional(&mut *c)
    .await?
    .as_ref()
    .map(decision_of)
    .transpose()
}

/// The decision in the asset audit, in its transaction: workspace,
/// disposition, correlation, deciding principal and asset, in that order.
async fn audit_triage(
    c: &mut sqlx::PgConnection,
    [workspace, disposition, correlation, principal, asset]: [&str; 5],
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO nv_asset_audit(audit_id, workspace_id, stage, decision, reason, correlation_id, actor_principal_id, asset_id)
         VALUES (gen_random_uuid(), $1::uuid, 'triage', 'record', $2, $3, $4::uuid, $5::uuid)",
    )
    .bind(workspace)
    .bind(disposition)
    .bind(correlation)
    .bind(principal)
    .bind(asset)
    .execute(&mut *c)
    .await
    .map(|_| ())
}

/// Cuts rows read one past a cap back to the cap, and says whether any were cut.
fn past<T>(rows: &mut Vec<T>, cap: i64) -> bool {
    let cap = usize::try_from(cap).unwrap_or(usize::MAX);
    let over = rows.len() > cap;
    rows.truncate(cap);
    over
}

/// How the end of an accepted risk's last day reads back from the store.
async fn expiry_text(c: &mut sqlx::PgConnection, day: &str) -> Result<String, sqlx::Error> {
    sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
        "SELECT to_char(($1::date + 1)::timestamp, {TIME})"
    )))
    .bind(day)
    .fetch_one(&mut *c)
    .await
}

/// An accepted risk lapses at the end of a day after today and within a
/// year, by the database's clock.
async fn lapses_in_range(c: &mut sqlx::PgConnection, day: &str) -> Result<bool, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT $1::date > (clock_timestamp() AT TIME ZONE 'UTC')::date
            AND $1::date <= (clock_timestamp() AT TIME ZONE 'UTC')::date + 366",
    )
    .bind(day)
    .fetch_one(&mut *c)
    .await
}

impl AssetStore {
    /// The workspace's findings as they stand: those of each asset's latest
    /// succeeded scan (of one asset when `asset_id` names it), with their
    /// history and disposition, and what the scan before held that the
    /// latest does not.
    ///
    /// # Errors
    ///
    /// Any [`crate::StoreError`].
    pub async fn findings(
        &self,
        principal: &str,
        workspace: &str,
        asset_id: Option<&str>,
    ) -> Outcome<Standing> {
        let (w, a) = (workspace.to_owned(), asset_id.map(str::to_owned));
        self.transact(Scope::Owner { principal, workspace }, move |c| {
            Box::pin(async move {
                let (over_tracked, over_resolved) = (MAX_TRACKED.saturating_add(1), MAX_RESOLVED.saturating_add(1));
                let mut tracked = sqlx::query(sqlx::AssertSqlSafe(format!(
                    "{SCOPES}
                     SELECT f.finding_id, f.rule_id, f.category, f.severity, f.verdict, f.title, f.why, f.fix, f.path, f.line,
                            f.evidence::text AS evidence, f.engine_version, f.ruleset, l.asset_id::text AS asset_id, r.full_name, l.scan_id::text AS scan_id, l.commit_sha,
                            to_char(seen.first AT TIME ZONE 'UTC', {TIME}) AS first_seen, seen.scans AS occurrences,
                            CASE WHEN p.scan_id IS NULL THEN 'first_scan'
                                 WHEN EXISTS (SELECT 1 FROM nv_code_scan_findings pf WHERE pf.scan_id = p.scan_id AND pf.finding_id = f.finding_id) THEN 'persisting'
                                 ELSE 'new' END AS trend,
                            d.disposition, d.reason AS decided_reason,
                            to_char(d.expires_at AT TIME ZONE 'UTC', {TIME}) AS expires_text,
                            to_char(d.decided_at AT TIME ZONE 'UTC', {TIME}) AS decided_text,
                            COALESCE(d.expires_at <= now(), false) AS lapsed
                       FROM latest l
                       JOIN nv_code_scan_findings f ON f.scan_id = l.scan_id
                       JOIN nv_asset_repositories r ON r.asset_id = l.asset_id AND r.workspace_id = $1::uuid
                       LEFT JOIN previous p ON p.asset_id = l.asset_id
                       LEFT JOIN decided d ON d.asset_id = l.asset_id AND d.finding_id = f.finding_id
                       CROSS JOIN LATERAL (
                         SELECT min(s2.finished_at) AS first, count(*) AS scans
                           FROM nv_code_scans s2
                           JOIN nv_code_scan_findings f2 ON f2.scan_id = s2.scan_id AND f2.finding_id = f.finding_id
                          WHERE s2.workspace_id = $1::uuid AND s2.asset_id = l.asset_id AND s2.state = 'succeeded'
                       ) seen
                      ORDER BY CASE f.severity WHEN 'critical' THEN 0 WHEN 'serious' THEN 1 ELSE 2 END, r.full_name,
                               f.path NULLS LAST, f.line NULLS LAST, f.finding_id
                      LIMIT {over_tracked}"
                )))
                .bind(&w)
                .bind(&a)
                .fetch_all(&mut *c)
                .await?
                .iter()
                .map(tracked_of)
                .collect::<Result<Vec<_>, _>>()?;
                let tracked_truncated = past(&mut tracked, MAX_TRACKED);
                let mut resolved = sqlx::query(sqlx::AssertSqlSafe(format!(
                    "{SCOPES}
                     SELECT pf.finding_id, pf.rule_id, pf.severity, pf.title, pf.path, l.asset_id::text AS asset_id, r.full_name,
                            to_char(p.finished_at AT TIME ZONE 'UTC', {TIME}) AS last_seen, l.complete
                       FROM latest l
                       JOIN previous p ON p.asset_id = l.asset_id
                       JOIN nv_code_scan_findings pf ON pf.scan_id = p.scan_id
                       JOIN nv_asset_repositories r ON r.asset_id = l.asset_id AND r.workspace_id = $1::uuid
                      WHERE NOT EXISTS (SELECT 1 FROM nv_code_scan_findings lf WHERE lf.scan_id = l.scan_id AND lf.finding_id = pf.finding_id)
                      ORDER BY r.full_name, pf.path NULLS LAST, pf.finding_id
                      LIMIT {over_resolved}"
                )))
                .bind(&w)
                .bind(&a)
                .fetch_all(&mut *c)
                .await?
                .iter()
                .map(resolved_of)
                .collect::<Result<Vec<_>, _>>()?;
                let resolved_truncated = past(&mut resolved, MAX_RESOLVED);
                let assets_scanned: i64 = sqlx::query_scalar(
                    "SELECT count(DISTINCT asset_id) FROM nv_code_scans
                      WHERE workspace_id = $1::uuid AND state = 'succeeded' AND ($2::uuid IS NULL OR asset_id = $2::uuid)",
                )
                .bind(&w)
                .bind(&a)
                .fetch_one(&mut *c)
                .await?;
                Ok(Ok(Standing {
                    tracked,
                    resolved,
                    assets_scanned,
                    tracked_truncated,
                    resolved_truncated,
                }))
            })
        })
        .await
    }

    /// Every decision about one finding of one asset, newest first (at most 100).
    ///
    /// # Errors
    ///
    /// Any [`crate::StoreError`].
    pub async fn decisions(
        &self,
        principal: &str,
        workspace: &str,
        asset_id: &str,
        finding_id: &str,
    ) -> Outcome<Vec<Decision>> {
        let (w, p, a, f) = (
            workspace.to_owned(),
            principal.to_owned(),
            asset_id.to_owned(),
            finding_id.to_owned(),
        );
        self.transact(
            Scope::Owner {
                principal,
                workspace,
            },
            move |c| {
                Box::pin(async move {
                    let rows = sqlx::query(sqlx::AssertSqlSafe(format!(
                        "{} ORDER BY d.decided_at DESC, d.decision_id DESC LIMIT 100",
                        decisions_query("d.asset_id = $3::uuid AND d.finding_id = $4")
                    )))
                    .bind(&w)
                    .bind(&p)
                    .bind(&a)
                    .bind(&f)
                    .fetch_all(&mut *c)
                    .await?;
                    Ok(Ok(rows
                        .iter()
                        .map(decision_of)
                        .collect::<Result<Vec<_>, _>>()?))
                })
            },
        )
        .await
    }

    /// Records an owner's decision about a finding the asset's scans found.
    /// The same idempotency key again is the same decision; on another
    /// finding it is refused.
    ///
    /// # Errors
    ///
    /// Any [`crate::StoreError`].
    pub async fn decide_finding(
        &self,
        principal: &str,
        workspace: &str,
        decide: Decide<'_>,
        correlation: &str,
    ) -> Outcome<Decision> {
        let owned = (
            principal.to_owned(),
            workspace.to_owned(),
            decide.asset_id.to_owned(),
            decide.finding_id.to_owned(),
            decide.disposition.to_owned(),
            decide.reason.to_owned(),
            decide.expires_at.map(str::to_owned),
            decide.idempotency_key.to_owned(),
            correlation.to_owned(),
        );
        self.transact(Scope::Owner { principal, workspace }, move |c| {
            Box::pin(async move {
                let (p, w, a, finding, disposition, reason, expires, key, k) = owned;
                // What the stored decision would read back as, so a replayed key
                // is the same decision only if every part of it is the same.
                let expected = match expires.as_deref() {
                    Some(day) => Some(expiry_text(c, day).await?),
                    None => None,
                };
                let same = |decision: Decision| {
                    if decision.asset_id == a
                        && decision.finding_id == finding
                        && decision.disposition == disposition
                        && decision.reason == reason
                        && decision.expires_at == expected
                    {
                        Ok(decision)
                    } else {
                        Err(Refused::KeyReused)
                    }
                };
                if let Some(decision) = by_key(c, &w, &p, &key).await? {
                    return Ok(same(decision));
                }
                // Only a finding the asset's scans found can be decided.
                let found: bool = sqlx::query_scalar(
                    "SELECT EXISTS (SELECT 1 FROM nv_code_scans s
                                      JOIN nv_code_scan_findings x ON x.scan_id = s.scan_id AND x.finding_id = $3
                                     WHERE s.workspace_id = $1::uuid AND s.asset_id = $2::uuid AND s.state = 'succeeded')",
                )
                .bind(&w)
                .bind(&a)
                .bind(&finding)
                .fetch_one(&mut *c)
                .await?;
                if !found {
                    return Ok(Err(Refused::Unknown));
                }
                if let Some(day) = expires.as_deref()
                    && !lapses_in_range(c, day).await?
                {
                    return Ok(Err(Refused::OutOfRange));
                }
                let inserted: Option<String> = sqlx::query_scalar(
                    "INSERT INTO nv_code_finding_decisions(decision_id, workspace_id, asset_id, finding_id, disposition, reason,
                                                          expires_at, decided_by, idempotency_key)
                     VALUES (gen_random_uuid(), $1::uuid, $2::uuid, $3, $4, $5,
                             (($6::date + 1)::timestamp AT TIME ZONE 'UTC'), $7::uuid, $8)
                     ON CONFLICT (workspace_id, idempotency_key) DO NOTHING
                     RETURNING decision_id::text",
                )
                .bind(&w)
                .bind(&a)
                .bind(&finding)
                .bind(&disposition)
                .bind(&reason)
                .bind(&expires)
                .bind(&p)
                .bind(&key)
                .fetch_optional(&mut *c)
                .await?;
                // The owner's standing, held, read after the insert (as an
                // admission reads it): a suspension or removal that committed
                // first refuses this and undoes the insert; a later one waits.
                if inserted.is_some() && standing(c, &w, &p).await?.as_deref() != Some("owner") {
                    return Ok(Err(Refused::NotOwner));
                }
                // The waits above can cross midnight: the day must still be after
                // today by the clock read now, or the insert is undone.
                if inserted.is_some()
                    && let Some(day) = expires.as_deref()
                    && !lapses_in_range(c, day).await?
                {
                    return Ok(Err(Refused::OutOfRange));
                }
                let Some(decision_id) = inserted else {
                    // The same key, at the same time, recorded first.
                    return match by_key(c, &w, &p, &key).await? {
                        Some(decision) => Ok(same(decision)),
                        None => Err(sqlx::Error::RowNotFound),
                    };
                };
                audit_triage(c, [&w, &disposition, &k, &p, &a]).await?;
                let row = sqlx::query(sqlx::AssertSqlSafe(decisions_query(
                    "d.decision_id = $3::uuid",
                )))
                .bind(&w)
                .bind(&p)
                .bind(&decision_id)
                .fetch_one(&mut *c)
                .await?;
                Ok(Ok(decision_of(&row)?))
            })
        })
        .await
    }
}
