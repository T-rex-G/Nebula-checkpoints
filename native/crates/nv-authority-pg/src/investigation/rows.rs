//! What an investigation reads of the store. Every statement names the
//! workspace, and is held to a bound.

use std::collections::{HashMap, HashSet};

use sqlx::Row;
use sqlx::postgres::PgRow;

use super::{ASKED, DECISIONS, FINDINGS, MATCHES, Moment, REPOSITORIES, RESULTS, TIME};
use crate::activity::actor;
use crate::assurance::ACCESS;
use crate::dependencies::one_spelling;
use crate::findings::{Decision, decision_of, decisions_query};
use crate::scans::{ADVISORY_COLUMNS, Finding, finding_of};

/// An advisory as the feed has it now.
pub(super) struct AdvisoryRow {
    pub id: String,
    pub aliases: Vec<String>,
    pub severity: Option<String>,
    pub summary: String,
    pub modified: String,
    pub withdrawn: Option<String>,
}

/// A version of a repository that an advisory names, or named.
pub(super) struct MatchRow {
    pub judgement_id: String,
    pub asset_id: String,
    pub ecosystem: String,
    pub name: String,
    pub version: String,
    pub source: String,
    pub direct: bool,
    pub dev: bool,
    pub path: String,
    /// `affected` or `possible`, and why it is only possible.
    pub state: String,
    pub uncertain: Option<String>,
    pub fixed: Option<String>,
    pub brought: String,
    /// The scan whose inventory last listed that version.
    pub scan_id: String,
    pub since: String,
    pub ended_at: Option<String>,
    pub ended_reason: Option<String>,
}

impl MatchRow {
    pub(super) fn node(&self) -> String {
        format!("dependency:{}", self.judgement_id)
    }

    /// The version, as any spelling of its package's name has it.
    pub(super) fn subject(&self) -> String {
        subject(&self.ecosystem, &self.name, &self.version)
    }
}

pub(super) fn subject(ecosystem: &str, name: &str, version: &str) -> String {
    one_spelling(&format!("{ecosystem}/{name}@{version}"))
}

pub(super) struct RepositoryRow {
    pub asset_id: String,
    pub full_name: String,
    pub presence: String,
    /// Whether the workspace may still read it.
    pub access: bool,
}

/// A scan that succeeded.
pub(super) struct ScanRow {
    pub scan_id: String,
    pub commit_sha: String,
    pub trigger: String,
    pub finding_count: Option<i32>,
    pub finished_at: Option<String>,
    /// Whether it read the whole commit.
    pub complete: bool,
    /// Whether it could be compared with the result before it; none where it says nothing of that.
    pub alike: Option<bool>,
    /// Whether it has the finding that was asked about.
    pub has: bool,
}

/// A finding of a result, by what a chain tells of it.
pub(super) struct FindingRow {
    pub finding_id: String,
    pub rule_id: String,
    pub category: String,
    pub severity: String,
    pub verdict: String,
    pub title: String,
    pub path: Option<String>,
    pub line: Option<i32>,
    /// The package version it is about, if it is about one.
    pub subject: Option<String>,
    /// Whether it names the advisory, by whatever id.
    pub cites: bool,
    pub first_seen: Option<String>,
    /// What was decided of it and still holds; none where nothing was.
    pub disposition: Option<String>,
}

/// A record of the activity, joined to the change it was written after.
pub(super) struct EventRow {
    pub node: String,
    pub event_id: String,
    pub stage: String,
    pub decision: String,
    pub reason: String,
    pub actor: String,
    pub at: String,
    /// Matches begun and ended, results recalled, restored and changed.
    pub counts: [Option<i32>; 5],
}

/// The snapshot's clock.
pub(super) async fn moment(c: &mut sqlx::PgConnection) -> Result<String, sqlx::Error> {
    sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
        "SELECT to_char(now() AT TIME ZONE 'UTC', {TIME})"
    )))
    .fetch_one(c)
    .await
}

/// The feed's advisory of this id, or else the first that goes by it too.
pub(super) async fn advisory(
    c: &mut sqlx::PgConnection,
    asked: &str,
) -> Result<Option<AdvisoryRow>, sqlx::Error> {
    sqlx::query(sqlx::AssertSqlSafe(format!(
        "SELECT advisory_id, aliases, severity, summary, to_char(modified AT TIME ZONE 'UTC', {TIME}) AS modified,
                to_char(withdrawn AT TIME ZONE 'UTC', {TIME}) AS withdrawn
           FROM nv_advisories WHERE advisory_id = $1 OR $1 = ANY(aliases) ORDER BY advisory_id <> $1, advisory_id LIMIT 1"
    )))
    .bind(asked)
    .fetch_optional(c)
    .await?
    .map(|row| {
        Ok(AdvisoryRow {
            id: row.try_get("advisory_id")?,
            aliases: row.try_get("aliases")?,
            severity: row.try_get("severity")?,
            summary: row.try_get("summary")?,
            modified: row.try_get("modified")?,
            withdrawn: row.try_get("withdrawn")?,
        })
    })
    .transpose()
}

fn match_of(row: &PgRow) -> Result<MatchRow, sqlx::Error> {
    Ok(MatchRow {
        judgement_id: row.try_get("judgement_id")?,
        asset_id: row.try_get("asset_id")?,
        ecosystem: row.try_get("ecosystem")?,
        name: row.try_get("name")?,
        version: row.try_get("version")?,
        source: row.try_get("source")?,
        direct: row.try_get("direct")?,
        dev: row.try_get("dev")?,
        path: row.try_get("path")?,
        state: row.try_get("state")?,
        uncertain: row.try_get("uncertain")?,
        fixed: row.try_get("fixed")?,
        brought: row.try_get("brought")?,
        scan_id: row.try_get("scan_id")?,
        since: row.try_get("since")?,
        ended_at: row.try_get("ended_at")?,
        ended_reason: row.try_get("ended_reason")?,
    })
}

/// The versions of this workspace that the advisory names or named, those it
/// names now first; and whether there are more.
pub(super) async fn matches(
    c: &mut sqlx::PgConnection,
    workspace: &str,
    id: &str,
    asset: Option<&str>,
) -> Result<(Vec<MatchRow>, bool), sqlx::Error> {
    let mut rows: Vec<MatchRow> = sqlx::query(sqlx::AssertSqlSafe(format!(
        "SELECT o.judgement_id::text AS judgement_id, o.asset_id::text AS asset_id, o.ecosystem, o.name, o.version, o.source, o.direct, o.dev, o.path,
                o.state, o.uncertain, o.fixed, o.brought, o.scan_id::text AS scan_id, o.ended_reason,
                to_char(o.since AT TIME ZONE 'UTC', {TIME}) AS since, to_char(o.ended_at AT TIME ZONE 'UTC', {TIME}) AS ended_at
           FROM nv_asset_advisories o JOIN nv_asset_repositories r ON r.asset_id = o.asset_id AND r.workspace_id = $1::uuid
          WHERE o.workspace_id = $1::uuid AND o.advisory_id = $2 AND ($3::uuid IS NULL OR o.asset_id = $3::uuid)
          ORDER BY o.ended_at IS NOT NULL, o.state, r.full_name, o.asset_id, o.ecosystem, o.name, o.version, o.since DESC, o.judgement_id LIMIT $4"
    )))
    .bind(workspace)
    .bind(id)
    .bind(asset)
    .bind(MATCHES.saturating_add(1))
    .fetch_all(c)
    .await?
    .iter()
    .map(match_of)
    .collect::<Result<_, _>>()?;
    let more = i64::try_from(rows.len()).unwrap_or(i64::MAX) > MATCHES;
    if more {
        rows.pop();
    }
    Ok((rows, more))
}

/// The repositories of which a record states a package that the advisory is
/// about, and then those whose latest result has a finding that names it.
pub(super) async fn told_of(
    c: &mut sqlx::PgConnection,
    workspace: &str,
    id: &str,
    asset: Option<&str>,
    ids: &[String],
) -> Result<Vec<String>, sqlx::Error> {
    let over = i64::try_from(REPOSITORIES.saturating_add(1)).unwrap_or(i64::MAX);
    let mut told: Vec<String> = sqlx::query_scalar(
        "SELECT r.asset_id::text FROM nv_asset_repositories r
          WHERE r.workspace_id = $1::uuid AND ($3::uuid IS NULL OR r.asset_id = $3::uuid)
            AND EXISTS (SELECT 1 FROM nv_advisory_packages p JOIN nv_assurance_components o ON o.kind = p.ecosystem AND o.part = p.name
                         WHERE p.advisory_id = $2 AND o.asset_id = r.asset_id AND o.workspace_id = $1::uuid)
          ORDER BY r.full_name, r.asset_id LIMIT $4",
    )
    .bind(workspace)
    .bind(id)
    .bind(asset)
    .bind(over)
    .fetch_all(&mut *c)
    .await?;
    let cited: Vec<String> = sqlx::query_scalar(
        "WITH newest AS MATERIALIZED (
           SELECT DISTINCT ON (s.asset_id) s.asset_id, s.scan_id FROM nv_code_scans s
            WHERE s.workspace_id = $1::uuid AND s.state = 'succeeded' AND ($3::uuid IS NULL OR s.asset_id = $3::uuid)
            ORDER BY s.asset_id, s.finished_at DESC, s.scan_id)
         SELECT newest.asset_id::text FROM newest JOIN nv_asset_repositories r ON r.asset_id = newest.asset_id AND r.workspace_id = $1::uuid
          WHERE EXISTS (SELECT 1 FROM nv_code_scan_finding_advisories n
                         WHERE n.workspace_id = $1::uuid AND n.scan_id = newest.scan_id AND n.advisory_id = ANY($2::text[]))
          ORDER BY r.full_name, newest.asset_id LIMIT $4",
    )
    .bind(workspace)
    .bind(ids)
    .bind(asset)
    .bind(over)
    .fetch_all(&mut *c)
    .await?;
    told.extend(cited);
    Ok(told)
}

/// Those of these repositories that are this workspace's.
pub(super) async fn repositories(
    c: &mut sqlx::PgConnection,
    workspace: &str,
    assets: &[String],
) -> Result<HashMap<String, RepositoryRow>, sqlx::Error> {
    sqlx::query(sqlx::AssertSqlSafe(format!(
        "SELECT r.asset_id::text AS asset_id, r.full_name, r.presence, {ACCESS} AS access
           FROM nv_asset_repositories r WHERE r.workspace_id = $1::uuid AND r.asset_id = ANY($2::uuid[])"
    )))
    .bind(workspace)
    .bind(assets)
    .fetch_all(c)
    .await?
    .iter()
    .map(|row| {
        let asset_id: String = row.try_get("asset_id")?;
        let one = RepositoryRow {
            asset_id: asset_id.clone(),
            full_name: row.try_get("full_name")?,
            presence: row.try_get("presence")?,
            access: row.try_get("access")?,
        };
        Ok((asset_id, one))
    })
    .collect()
}

/// The repository's latest result, as every other read chooses it.
pub(super) async fn latest(
    c: &mut sqlx::PgConnection,
    [workspace, asset]: [&str; 2],
) -> Result<Option<String>, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT s.scan_id::text FROM nv_code_scans s WHERE s.workspace_id = $1::uuid AND s.asset_id = $2::uuid AND s.state = 'succeeded'
          ORDER BY s.finished_at DESC, s.scan_id LIMIT 1",
    )
    .bind(workspace)
    .bind(asset)
    .fetch_optional(c)
    .await
}

/// What is told of a scan, and whether it has the finding `$4`.
fn scan_columns() -> String {
    format!(
        "SELECT s.scan_id::text AS scan_id, s.commit_sha, s.trigger, s.finding_count, to_char(s.finished_at AT TIME ZONE 'UTC', {TIME}) AS finished_at,
                COALESCE(s.coverage -> 'complete' = 'true'::jsonb, false) AS complete, (s.coverage -> 'change' ->> 'alike')::boolean AS alike,
                EXISTS (SELECT 1 FROM nv_code_scan_findings f WHERE f.scan_id = s.scan_id AND f.finding_id = $4) AS has
           FROM nv_code_scans s WHERE s.workspace_id = $1::uuid AND s.asset_id = $2::uuid AND s.state = 'succeeded'"
    )
}

fn scan_of(row: &PgRow) -> Result<ScanRow, sqlx::Error> {
    Ok(ScanRow {
        scan_id: row.try_get("scan_id")?,
        commit_sha: row.try_get("commit_sha")?,
        trigger: row.try_get("trigger")?,
        finding_count: row.try_get("finding_count")?,
        finished_at: row.try_get("finished_at")?,
        complete: row.try_get("complete")?,
        alike: row.try_get("alike")?,
        has: row.try_get("has")?,
    })
}

/// These scans of a repository, the latest first.
pub(super) async fn scans(
    c: &mut sqlx::PgConnection,
    [workspace, asset]: [&str; 2],
    named: &[String],
) -> Result<Vec<ScanRow>, sqlx::Error> {
    sqlx::query(sqlx::AssertSqlSafe(format!(
        "{} AND s.scan_id = ANY($3::uuid[]) ORDER BY s.finished_at DESC, s.scan_id",
        scan_columns()
    )))
    .bind(workspace)
    .bind(asset)
    .bind(named)
    .bind(None::<&str>)
    .fetch_all(c)
    .await?
    .iter()
    .map(scan_of)
    .collect()
}

/// The latest results of a repository, one past the bound, each with whether it has this finding.
pub(super) async fn results(
    c: &mut sqlx::PgConnection,
    [workspace, asset]: [&str; 2],
    finding: &str,
) -> Result<Vec<ScanRow>, sqlx::Error> {
    sqlx::query(sqlx::AssertSqlSafe(format!(
        "{} ORDER BY s.finished_at DESC, s.scan_id LIMIT $3",
        scan_columns()
    )))
    .bind(workspace)
    .bind(asset)
    .bind(RESULTS.saturating_add(1))
    .bind(finding)
    .fetch_all(c)
    .await?
    .iter()
    .map(scan_of)
    .collect()
}

/// The findings of a result that name one of these advisories, or that are
/// about one of these versions, the gravest first and one past the bound.
///
/// When each was first seen is looked for in every result before, from the
/// first on, and so of those alone that are told.
pub(super) async fn about(
    c: &mut sqlx::PgConnection,
    [workspace, asset, scan]: [&str; 3],
    ids: &[String],
    versions: &HashSet<String>,
) -> Result<Vec<FindingRow>, sqlx::Error> {
    let gravest = "CASE f.severity WHEN 'critical' THEN 0 WHEN 'serious' THEN 1 ELSE 2 END, f.path NULLS LAST, f.line NULLS LAST, f.finding_id";
    let asked = sqlx::query(sqlx::AssertSqlSafe(format!(
        "WITH f AS MATERIALIZED (
           SELECT f.finding_id, f.severity, f.path, f.line, f.evidence -> 'subject' AS subject,
                  EXISTS (SELECT 1 FROM nv_code_scan_finding_advisories n WHERE n.scan_id = f.scan_id AND n.finding_id = f.finding_id AND n.advisory_id = ANY($3::text[])) AS cites
             FROM nv_code_scan_findings f WHERE f.workspace_id = $1::uuid AND f.scan_id = $2::uuid)
         SELECT f.finding_id, f.cites, (f.subject ->> 'ecosystem') || '/' || (f.subject ->> 'package') || '@' || (f.subject ->> 'version') AS subject
           FROM f WHERE f.cites OR (f.subject ->> 'package') IS NOT NULL ORDER BY f.cites DESC, {gravest} LIMIT $4"
    )))
    .bind(workspace)
    .bind(scan)
    .bind(ids)
    .bind(ASKED)
    .fetch_all(&mut *c)
    .await?;
    // By id: the version it is about, as any spelling has it, and whether it names the advisory.
    let mut told: HashMap<String, (Option<String>, bool)> = HashMap::new();
    for row in &asked {
        let subject: Option<String> = row.try_get("subject")?;
        let subject = subject.map(|subject| one_spelling(&subject));
        let cites: bool = row.try_get("cites")?;
        if told.len() <= FINDINGS
            && (cites || subject.as_ref().is_some_and(|one| versions.contains(one)))
        {
            told.insert(row.try_get("finding_id")?, (subject, cites));
        }
    }
    let chosen: Vec<&String> = told.keys().collect();
    sqlx::query(sqlx::AssertSqlSafe(format!(
        "SELECT f.finding_id, f.rule_id, f.category, f.severity, f.verdict, f.title, f.path, f.line,
                to_char(seen.first AT TIME ZONE 'UTC', {TIME}) AS first_seen, held.disposition
           FROM nv_code_scan_findings f
          CROSS JOIN LATERAL (
            SELECT s.finished_at AS first FROM nv_code_scans s WHERE s.workspace_id = $1::uuid AND s.asset_id = $2::uuid AND s.state = 'succeeded'
               AND EXISTS (SELECT 1 FROM nv_code_scan_findings h WHERE h.scan_id = s.scan_id AND h.finding_id = f.finding_id OFFSET 0)
             ORDER BY s.finished_at LIMIT 1) seen
           LEFT JOIN LATERAL (
            SELECT CASE WHEN d.expires_at <= now() THEN 'open' ELSE d.disposition END AS disposition FROM nv_code_finding_decisions d
             WHERE d.workspace_id = $1::uuid AND d.asset_id = $2::uuid AND d.finding_id = f.finding_id ORDER BY d.decided_at DESC, d.decision_id DESC LIMIT 1) held ON true
          WHERE f.workspace_id = $1::uuid AND f.scan_id = $3::uuid AND f.finding_id = ANY($4::text[])
          ORDER BY {gravest}"
    )))
    .bind(workspace)
    .bind(asset)
    .bind(scan)
    .bind(chosen)
    .fetch_all(c)
    .await?
    .iter()
    .map(|row| {
        let finding_id: String = row.try_get("finding_id")?;
        let (subject, cites) = told.get(&finding_id).cloned().unwrap_or_default();
        Ok(FindingRow {
            finding_id,
            rule_id: row.try_get("rule_id")?,
            category: row.try_get("category")?,
            severity: row.try_get("severity")?,
            verdict: row.try_get("verdict")?,
            title: row.try_get("title")?,
            path: row.try_get("path")?,
            line: row.try_get("line")?,
            subject,
            cites,
            first_seen: row.try_get("first_seen")?,
            disposition: row.try_get("disposition")?,
        })
    })
    .collect()
}

/// When each claim of the repository was written: later than what it is of was
/// observed, since a result is asked about after it is published.
pub(super) async fn written(
    c: &mut sqlx::PgConnection,
    [workspace, asset]: [&str; 2],
) -> Result<HashMap<String, String>, sqlx::Error> {
    sqlx::query(sqlx::AssertSqlSafe(format!(
        "SELECT claim_id::text AS claim_id, to_char(recorded_at AT TIME ZONE 'UTC', {TIME}) AS at FROM nv_assurance_claims
          WHERE workspace_id = $1::uuid AND asset_id = $2::uuid"
    )))
    .bind(workspace)
    .bind(asset)
    .fetch_all(c)
    .await?
    .iter()
    .map(|row| Ok((row.try_get("claim_id")?, row.try_get("at")?)))
    .collect()
}

/// A finding as this result has it.
pub(super) async fn finding(
    c: &mut sqlx::PgConnection,
    [workspace, scan]: [&str; 2],
    id: &str,
) -> Result<Option<Finding>, sqlx::Error> {
    sqlx::query(sqlx::AssertSqlSafe(format!(
        "SELECT f.finding_id, f.rule_id, f.category, f.severity, f.verdict, f.title, f.why, f.fix, f.path, f.line, f.evidence::text AS evidence, {ADVISORY_COLUMNS}
           FROM nv_code_scan_findings f WHERE f.workspace_id = $1::uuid AND f.scan_id = $2::uuid AND f.finding_id = $3"
    )))
    .bind(workspace)
    .bind(scan)
    .bind(id)
    .fetch_optional(c)
    .await?
    .as_ref()
    .map(finding_of)
    .transpose()
}

/// What was decided of a finding, the latest first and one past the bound.
pub(super) async fn decisions(
    c: &mut sqlx::PgConnection,
    [workspace, principal, asset]: [&str; 3],
    id: &str,
) -> Result<Vec<Decision>, sqlx::Error> {
    sqlx::query(sqlx::AssertSqlSafe(format!(
        "{} ORDER BY d.decided_at DESC, d.decision_id DESC LIMIT $5",
        decisions_query("d.asset_id = $3::uuid AND d.finding_id = $4")
    )))
    .bind(workspace)
    .bind(principal)
    .bind(asset)
    .bind(id)
    .bind(DECISIONS.saturating_add(1))
    .fetch_all(c)
    .await?
    .iter()
    .map(decision_of)
    .collect()
}

/// The activity's first record of such a change from the second in which each
/// of these was written on, of this repository, within five: found by the
/// time, so that what a workspace recorded in all is never gone through. A
/// record of another kind may lie in that same second, and is told by what it
/// does not count; one from when the next change was written on is of that. Of
/// a finding only a record that names it is taken.
pub(super) async fn recorded(
    c: &mut sqlx::PgConnection,
    [workspace, principal, asset]: [&str; 3],
    moments: &[Moment],
    finding: Option<&str>,
) -> Result<Vec<EventRow>, sqlx::Error> {
    let of = |value: fn(&Moment) -> &str| moments.iter().map(value).collect::<Vec<&str>>();
    sqlx::query(sqlx::AssertSqlSafe(format!(
        "SELECT m.node, e.* FROM unnest($4::text[], $5::text[]::timestamptz[], $6::text[], $8::text[]::timestamptz[]) WITH ORDINALITY AS m(node, at, stage, until, place)
          CROSS JOIN LATERAL (
            SELECT a.audit_id::text AS event_id, a.stage, a.decision, a.reason,
                   CASE WHEN a.actor_principal_id IS NULL THEN '{service}' WHEN a.actor_principal_id = $3::uuid THEN '{you}' ELSE '{member}' END AS actor,
                   to_char(a.at AT TIME ZONE 'UTC', {TIME}) AS at, a.advisories_begun, a.advisories_ended, a.claims_recalled, a.claims_restored, a.claims_changed
              FROM nv_asset_audit a
             WHERE a.workspace_id = $1::uuid AND a.at >= m.at AND a.at < LEAST(m.at + interval '5 seconds', m.until) AND a.asset_id = $2::uuid AND a.stage = m.stage
               AND (m.stage <> 'advisory' OR a.advisories_begun IS NOT NULL) AND (m.stage <> 'assurance' OR a.claims_changed IS NOT NULL)
               AND ($7::text IS NULL OR a.finding_id = $7)
             ORDER BY a.at, a.audit_id LIMIT 1) e
          ORDER BY m.place",
        service = actor::SERVICE,
        you = actor::YOU,
        member = actor::MEMBER,
    )))
    .bind(workspace)
    .bind(asset)
    .bind(principal)
    .bind(of(|one| &one.node))
    .bind(of(|one| &one.at))
    .bind(of(|one| one.stage))
    .bind(finding)
    .bind(moments.iter().map(|one| one.until.as_deref()).collect::<Vec<_>>())
    .fetch_all(c)
    .await?
    .iter()
    .map(|row| {
        Ok(EventRow {
            node: row.try_get("node")?,
            event_id: row.try_get("event_id")?,
            stage: row.try_get("stage")?,
            decision: row.try_get("decision")?,
            reason: row.try_get("reason")?,
            actor: row.try_get("actor")?,
            at: row.try_get("at")?,
            counts: [
                row.try_get("advisories_begun")?,
                row.try_get("advisories_ended")?,
                row.try_get("claims_recalled")?,
                row.try_get("claims_restored")?,
                row.try_get("claims_changed")?,
            ],
        })
    })
    .collect()
}
