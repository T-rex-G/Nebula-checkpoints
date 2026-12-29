//! What an investigation reads of the store. Every statement names the
//! workspace, and is held to a bound.

use std::collections::{HashMap, HashSet};

use nv_manifests::name_key;
use sqlx::Row;
use sqlx::postgres::PgRow;

use super::{ASKED, DECISIONS, FINDINGS, MATCHES, Moment, REPOSITORIES, RESULTS, TEXTS, TIME};
use crate::activity::actor;
use crate::assurance::ACCESS;
use crate::dependencies::one_spelling;
use crate::findings::{Decision, decision_of, decisions_query};
use crate::provenance::heeded;
use crate::scans::{ADVISORY_COLUMNS, Finding, changed, finding_of};

/// How many advisories that go by one id are told of.
const GOES_BY: usize = 10;
/// Whether the reasons of the answer `t` name the advisory `$2`.
const NAMES_IT: &str = "t.because @> jsonb_build_array(jsonb_build_object('advisory', $2::text))";
/// Joins the package `p` to the repository `r` where a record of it that is
/// anybody's word states that part. It is looked up in one repository at a
/// time: the index of the parts begins with that, and else those of every
/// workspace are read. The record comes second, one at a time (`OFFSET 0`): the
/// planner would choose the order by the rows of all workspaces together, and
/// so by what another one has.
fn stated_there() -> String {
    let heeded = heeded("said");
    format!(
        "CROSS JOIN LATERAL (SELECT 1 FROM nv_assurance_components o
            CROSS JOIN LATERAL (SELECT 1 FROM nv_assurance_records said WHERE said.record_id = o.record_id AND {heeded} OFFSET 0) said
           WHERE o.asset_id = r.asset_id AND o.kind = p.ecosystem AND o.part = p.name AND o.workspace_id = $1::uuid LIMIT 1) there"
    )
}

/// Whether the doubt `d` is about a result that is anybody's word: one of a
/// scan, or one of a record that was not signed by a taken-back key alone.
/// Which advisory is followed would else be a thief's to choose. It is asked of
/// one doubt at a time, and in this order, as [`stated_there`] is.
fn is_of_a_word() -> String {
    let heeded = heeded("said");
    format!(
        "NOT EXISTS (SELECT 1 FROM nv_assurance_claims o
            CROSS JOIN LATERAL (SELECT 1 FROM nv_assurance_records said WHERE said.record_id = o.record_id AND NOT {heeded} OFFSET 0) said
           WHERE o.claim_id = d.claim_id OFFSET 0)"
    )
}

/// Of the advisory `a`, each package of the workspace that it was told to be
/// about. `OFFSET 0`: what is worked out here would else be written into each
/// lookup of a part, and there the index does not take it, since the table's
/// policy has to be asked before it. Over 2,000 repositories with a build of
/// fifty parts each, an answer about an advisory of fifty packages took nine to
/// eleven seconds, and takes less than one.
const ABOUT: &str = "CROSS JOIN LATERAL (SELECT split_part(one, '/', 1) AS ecosystem, substr(one, strpos(one, '/') + 1) AS name FROM unnest(a.about) AS one OFFSET 0) p";

/// An advisory as the workspace was told of it last.
pub(super) struct AdvisoryRow {
    pub id: String,
    pub aliases: Vec<String>,
    pub severity: Option<String>,
    pub summary: String,
    /// None where only the id is known.
    pub modified: Option<String>,
    pub withdrawn: Option<String>,
    /// Whether the feed as it is now is what it was told by.
    pub now: bool,
    /// The date of the feed that it was told by, and whether that said where it
    /// is from: only then is there a date.
    pub as_of: Option<String>,
    pub of_source: bool,
    /// Since when it is told in these words, where that is known, and whether
    /// it was told in others before that are not kept.
    pub since: Option<String>,
    pub had_others: bool,
}

/// A text that an advisory was told in before: from when, where that is known,
/// until when.
pub(super) struct TextRow {
    /// Which of them it is, from the first on.
    pub nth: i64,
    pub since: Option<String>,
    pub until: String,
    pub modified: String,
    pub withdrawn: Option<String>,
    pub severity: Option<String>,
    pub summary: String,
}

impl AdvisoryRow {
    /// Its own id, and every other that it goes by.
    pub(super) fn names(&self) -> impl Iterator<Item = &str> {
        let others = self.aliases.iter().map(String::as_str);
        std::iter::once(self.id.as_str()).chain(others)
    }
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

/// The advisories of this id, or that go by it too, that the workspace was
/// told of: the one of that very id first, and of the others those that the
/// feed as it is now says before the rest, and one that was withdrawn last. An
/// id that another goes by is nobody's alone: two databases may each have a
/// record of one weakness, and name other versions by it.
pub(super) async fn advisories(
    c: &mut sqlx::PgConnection,
    workspace: &str,
    asked: &str,
) -> Result<Vec<AdvisoryRow>, sqlx::Error> {
    sqlx::query(sqlx::AssertSqlSafe(format!(
        "SELECT a.advisory_id, a.aliases, a.severity, a.summary, to_char(a.modified AT TIME ZONE 'UTC', {TIME}) AS modified,
                to_char(a.withdrawn AT TIME ZONE 'UTC', {TIME}) AS withdrawn, to_char(a.told_as_of AT TIME ZONE 'UTC', {TIME}) AS as_of,
                to_char(a.since AT TIME ZONE 'UTC', {TIME}) AS since, a.source IS NOT NULL AS of_source,
                a.told_seq > 0 AND a.told_seq IS NOT DISTINCT FROM (SELECT f.seq FROM nv_advisory_feed f) AS now,
                a.known_since IS DISTINCT FROM (SELECT COALESCE((array_agg(t.since ORDER BY t.until))[1], CASE WHEN count(*) = 0 THEN a.since END)
                                                  FROM nv_workspace_advisory_texts t WHERE t.workspace_id = a.workspace_id AND t.advisory_id = a.advisory_id) AS had_others
           FROM nv_workspace_advisories a WHERE a.workspace_id = $1::uuid AND (a.advisory_id = $2 OR $2 = ANY(a.aliases))
          ORDER BY a.advisory_id <> $2, a.withdrawn IS NOT NULL, now DESC, a.advisory_id LIMIT {GOES_BY}"
    )))
    .bind(workspace)
    .bind(asked)
    .fetch_all(c)
    .await?
    .iter()
    .map(|row| {
        Ok(AdvisoryRow {
            id: row.try_get("advisory_id")?,
            aliases: row.try_get("aliases")?,
            severity: row.try_get("severity")?,
            summary: row.try_get("summary")?,
            modified: row.try_get("modified")?,
            withdrawn: row.try_get("withdrawn")?,
            now: row.try_get("now")?,
            as_of: row.try_get("as_of")?,
            of_source: row.try_get("of_source")?,
            since: row.try_get("since")?,
            had_others: row.try_get("had_others")?,
        })
    })
    .collect()
}

/// The texts that the workspace was told the advisory in before the one of
/// now, the latest first and one past the bound.
pub(super) async fn texts(
    c: &mut sqlx::PgConnection,
    [workspace, id]: [&str; 2],
) -> Result<Vec<TextRow>, sqlx::Error> {
    sqlx::query(sqlx::AssertSqlSafe(format!(
        "SELECT row_number() OVER (ORDER BY t.until) AS nth, to_char(t.since AT TIME ZONE 'UTC', {TIME}) AS since, to_char(t.until AT TIME ZONE 'UTC', {TIME}) AS until,
                to_char(t.modified AT TIME ZONE 'UTC', {TIME}) AS modified, to_char(t.withdrawn AT TIME ZONE 'UTC', {TIME}) AS withdrawn, t.severity, t.summary
           FROM nv_workspace_advisory_texts t WHERE t.workspace_id = $1::uuid AND t.advisory_id = $2 ORDER BY t.until DESC LIMIT $3"
    )))
    .bind(workspace)
    .bind(id)
    .bind(TEXTS.saturating_add(1))
    .fetch_all(c)
    .await?
    .iter()
    .map(|row| {
        Ok(TextRow {
            nth: row.try_get("nth")?,
            since: row.try_get("since")?,
            until: row.try_get("until")?,
            modified: row.try_get("modified")?,
            withdrawn: row.try_get("withdrawn")?,
            severity: row.try_get("severity")?,
            summary: row.try_get("summary")?,
        })
    })
    .collect()
}

/// How an advisory is joined to the workspace, or to the one repository of it
/// that was asked about.
pub(super) struct Joined {
    /// Whether it names or named a version there.
    pub names: bool,
    /// Whether a record there states a package that it is or was about.
    pub is_of_a_part: bool,
    /// Whether a result there was ever in doubt because of it.
    pub doubted: bool,
    /// Which packages of the workspace it was told to be about, each an
    /// ecosystem and the key of a name.
    pub about: HashSet<(String, String)>,
}

/// How each of these advisories is joined, by its id. What each `EXISTS` asks
/// is asked of one advisory at a time (`OFFSET 0`): the planner may else read
/// all that the workspace has once and for all, and whether it does goes by the
/// rows of others, as with [`stated_there`].
pub(super) async fn joined(
    c: &mut sqlx::PgConnection,
    workspace: &str,
    asset: Option<&str>,
    ids: &[&str],
) -> Result<HashMap<String, Joined>, sqlx::Error> {
    let (stated_there, is_of_a_word) = (stated_there(), is_of_a_word());
    sqlx::query(sqlx::AssertSqlSafe(format!(
        "WITH r AS MATERIALIZED (SELECT asset_id FROM nv_asset_repositories WHERE workspace_id = $1::uuid AND ($2::uuid IS NULL OR asset_id = $2::uuid))
         SELECT a.advisory_id, a.about,
                EXISTS (SELECT 1 FROM nv_asset_advisories o WHERE o.workspace_id = $1::uuid AND o.advisory_id = a.advisory_id AND ($2::uuid IS NULL OR o.asset_id = $2::uuid) OFFSET 0) AS names,
                EXISTS (SELECT 1 FROM r {ABOUT} {stated_there}) AS is_of_a_part,
                EXISTS (SELECT 1 FROM nv_assurance_doubts d WHERE d.workspace_id = $1::uuid AND d.advisory_id = a.advisory_id AND ($2::uuid IS NULL OR d.asset_id = $2::uuid) AND {is_of_a_word} OFFSET 0) AS doubted
           FROM nv_workspace_advisories a WHERE a.workspace_id = $1::uuid AND a.advisory_id = ANY($3::text[])"
    )))
    .bind(workspace)
    .bind(asset)
    .bind(ids)
    .fetch_all(c)
    .await?
    .iter()
    .map(|row| {
        let about: Vec<String> = row.try_get("about")?;
        let package = |one: &String| {
            let (ecosystem, name) = one.split_once('/')?;
            Some((ecosystem.to_owned(), name.to_owned()))
        };
        let joined = Joined {
            names: row.try_get("names")?,
            is_of_a_part: row.try_get("is_of_a_part")?,
            doubted: row.try_get("doubted")?,
            about: about.iter().filter_map(package).collect(),
        };
        Ok((row.try_get("advisory_id")?, joined))
    })
    .collect()
}

/// A finding that cites an advisory: by which names, and which package it is
/// about, by its ecosystem and the key of its name, where it is about one.
pub(super) struct Citation {
    id: String,
    cve: Option<String>,
    pub about: Option<(String, String)>,
}

impl Citation {
    /// Whether it is by a name of this advisory.
    pub(super) fn is_of(&self, one: &AdvisoryRow) -> bool {
        one.names()
            .any(|name| name == self.id || Some(name) == self.cve.as_deref())
    }
}

/// The findings of the latest results that cite an advisory by one of these
/// names, those that say the same once.
pub(super) async fn citing(
    c: &mut sqlx::PgConnection,
    workspace: &str,
    asset: Option<&str>,
    names: &[&str],
) -> Result<Vec<Citation>, sqlx::Error> {
    sqlx::query(
        "SELECT DISTINCT n.advisory_id, n.cve, f.evidence -> 'subject' ->> 'ecosystem' AS ecosystem, f.evidence -> 'subject' ->> 'package' AS package
           FROM nv_asset_repositories r
          CROSS JOIN LATERAL (SELECT s.scan_id FROM nv_code_scans s WHERE s.workspace_id = $1::uuid AND s.asset_id = r.asset_id AND s.state = 'succeeded'
                               ORDER BY s.finished_at DESC, s.scan_id LIMIT $4) latest
           JOIN nv_code_scan_finding_advisories n ON n.scan_id = latest.scan_id AND n.workspace_id = $1::uuid
                                                 AND (n.advisory_id = ANY($3::text[]) OR n.cve = ANY($3::text[]))
           JOIN nv_code_scan_findings f ON f.scan_id = n.scan_id AND f.finding_id = n.finding_id
          WHERE r.workspace_id = $1::uuid AND ($2::uuid IS NULL OR r.asset_id = $2::uuid)",
    )
    .bind(workspace)
    .bind(asset)
    .bind(names)
    .bind(RESULTS)
    .fetch_all(c)
    .await?
    .iter()
    .map(|row| {
        let ecosystem: Option<String> = row.try_get("ecosystem")?;
        let package: Option<(String, String)> = ecosystem.zip(row.try_get("package")?);
        Ok(Citation {
            id: row.try_get("advisory_id")?,
            cve: row.try_get("cve")?,
            about: package.map(|(ecosystem, name)| {
                let key = name_key(&ecosystem, &name);
                (ecosystem, key)
            }),
        })
    })
    .collect()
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

/// The versions of this workspace that the advisory names or named: those of
/// repositories that may be read first, since what is kept of one given up is
/// judged no more, and of these what it names now; and whether there are more.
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
          ORDER BY {ACCESS} DESC, o.ended_at IS NOT NULL, o.state, r.full_name, o.asset_id, o.ecosystem, o.name, o.version, o.since DESC, o.judgement_id LIMIT $4"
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

/// Whether a repository of this workspace that is none of these has a version
/// that the advisory names or named.
pub(super) async fn elsewhere(
    c: &mut sqlx::PgConnection,
    [workspace, id]: [&str; 2],
    named: &[String],
) -> Result<bool, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM nv_asset_advisories o WHERE o.workspace_id = $1::uuid AND o.advisory_id = $2 AND o.asset_id <> ALL($3::uuid[]))",
    )
    .bind(workspace)
    .bind(id)
    .bind(named)
    .fetch_one(c)
    .await
}

/// The repositories of which a record states a package that the advisory is
/// about, or was, or of which a result was ever in doubt because of it. An
/// advisory that was corrected may name nothing here by now, and what it had put
/// in doubt is still told.
///
/// Those that may be read come first, and then those of which a result has the
/// advisory among its reasons, and of these one that a newer took the place of
/// after one that stands: so where only a few are followed, a result in doubt
/// is among them wherever there is one.
pub(super) async fn told_of(
    c: &mut sqlx::PgConnection,
    [workspace, id]: [&str; 2],
    asset: Option<&str>,
) -> Result<Vec<String>, sqlx::Error> {
    let (stated_there, is_of_a_word) = (stated_there(), is_of_a_word());
    sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
        "WITH stated AS MATERIALIZED (
           SELECT r.asset_id, r.full_name, {ACCESS} AS access FROM nv_asset_repositories r
            WHERE r.workspace_id = $1::uuid AND ($3::uuid IS NULL OR r.asset_id = $3::uuid)
              AND (EXISTS (SELECT 1 FROM nv_assurance_doubts d WHERE d.workspace_id = $1::uuid AND d.advisory_id = $2 AND d.asset_id = r.asset_id AND {is_of_a_word} OFFSET 0)
                   OR EXISTS (SELECT 1 FROM nv_workspace_advisories a {ABOUT} {stated_there} WHERE a.workspace_id = $1::uuid AND a.advisory_id = $2)))
         SELECT stated.asset_id::text FROM stated CROSS JOIN LATERAL (
           SELECT min(CASE d.state WHEN 'replaced' THEN 1 ELSE 0 END) AS place
             FROM (SELECT d.claim_id, t.state FROM nv_assurance_doubts d
                    CROSS JOIN LATERAL (SELECT t.state FROM nv_assurance_standings t WHERE t.claim_id = d.claim_id AND {NAMES_IT} OFFSET 0) t
                    WHERE d.workspace_id = $1::uuid AND d.advisory_id = $2 AND d.asset_id = stated.asset_id OFFSET 0) d
            WHERE {is_of_a_word}) doubted
          ORDER BY stated.access DESC, doubted.place NULLS LAST, stated.full_name, stated.asset_id LIMIT $4"
    )))
    .bind(workspace)
    .bind(id)
    .bind(asset)
    .bind(i64::try_from(REPOSITORIES.saturating_add(1)).unwrap_or(i64::MAX))
    .fetch_all(c)
    .await
}

/// The repositories of which a finding names one of these advisories, by its
/// own id or by its CVE, in one of so many of the latest results.
pub(super) async fn cited(
    c: &mut sqlx::PgConnection,
    workspace: &str,
    asset: Option<&str>,
    ids: &[String],
    results: i64,
) -> Result<Vec<String>, sqlx::Error> {
    sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
        "SELECT r.asset_id::text FROM nv_asset_repositories r
          WHERE r.workspace_id = $1::uuid AND ($3::uuid IS NULL OR r.asset_id = $3::uuid)
            AND EXISTS (SELECT 1 FROM (SELECT s.scan_id FROM nv_code_scans s WHERE s.workspace_id = $1::uuid AND s.asset_id = r.asset_id AND s.state = 'succeeded'
                                        ORDER BY s.finished_at DESC, s.scan_id LIMIT $5) latest
                          JOIN nv_code_scan_finding_advisories n ON n.scan_id = latest.scan_id
                         WHERE n.workspace_id = $1::uuid AND (n.advisory_id = ANY($2::text[]) OR n.cve = ANY($2::text[])))
          ORDER BY {ACCESS} DESC, r.full_name, r.asset_id LIMIT $4"
    )))
    .bind(workspace)
    .bind(ids)
    .bind(asset)
    .bind(i64::try_from(REPOSITORIES.saturating_add(1)).unwrap_or(i64::MAX))
    .bind(results)
    .fetch_all(c)
    .await
}

/// Those of these claims that had the advisory among their reasons at any
/// time, whether or not that answer is among those that are told.
pub(super) async fn doubted(
    c: &mut sqlx::PgConnection,
    [workspace, id]: [&str; 2],
    claims: &[&str],
) -> Result<HashSet<String>, sqlx::Error> {
    let ids: Vec<String> = sqlx::query_scalar(
        "SELECT d.claim_id::text FROM nv_assurance_doubts d WHERE d.workspace_id = $1::uuid AND d.advisory_id = $2 AND d.claim_id = ANY($3::uuid[])",
    )
    .bind(workspace)
    .bind(id)
    .bind(claims)
    .fetch_all(c)
    .await?;
    Ok(ids.into_iter().collect())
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
                COALESCE(s.coverage -> 'complete' = 'true'::jsonb, false) AS complete, ({change} ->> 'alike')::boolean AS alike,
                EXISTS (SELECT 1 FROM nv_code_scan_findings f WHERE f.scan_id = s.scan_id AND f.finding_id = $4) AS has
           FROM nv_code_scans s WHERE s.workspace_id = $1::uuid AND s.asset_id = $2::uuid AND s.state = 'succeeded'",
        change = changed("s")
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
/// about one of these versions, the gravest first and one past the bound; and
/// whether there were more to look at than were.
///
/// When each was first seen is looked for in every result before, from the
/// first on, and so of those alone that are told.
pub(super) async fn about(
    c: &mut sqlx::PgConnection,
    [workspace, asset, scan]: [&str; 3],
    ids: &[String],
    versions: &HashSet<String>,
) -> Result<(Vec<FindingRow>, bool), sqlx::Error> {
    let gravest = "CASE f.severity WHEN 'critical' THEN 0 WHEN 'serious' THEN 1 ELSE 2 END, f.path NULLS LAST, f.line NULLS LAST, f.finding_id";
    // Of a package's findings those of another version are passed over here; whether the package is the one is compared below.
    let numbers: Vec<String> = versions
        .iter()
        .filter_map(|one| Some(one.rsplit_once('@')?.1.to_lowercase()))
        .collect();
    let mut asked = sqlx::query(sqlx::AssertSqlSafe(format!(
        "WITH f AS MATERIALIZED (
           SELECT f.finding_id, f.severity, f.path, f.line, f.evidence -> 'subject' AS subject,
                  EXISTS (SELECT 1 FROM nv_code_scan_finding_advisories n WHERE n.workspace_id = $1::uuid AND n.scan_id = f.scan_id AND n.finding_id = f.finding_id
                             AND (n.advisory_id = ANY($3::text[]) OR n.cve = ANY($3::text[]))) AS cites
             FROM nv_code_scan_findings f WHERE f.workspace_id = $1::uuid AND f.scan_id = $2::uuid)
         SELECT f.finding_id, f.cites, (f.subject ->> 'ecosystem') || '/' || (f.subject ->> 'package') || '@' || (f.subject ->> 'version') AS subject
           FROM f WHERE f.cites OR lower(f.subject ->> 'version') = ANY($5::text[]) ORDER BY f.cites DESC, {gravest} LIMIT $4"
    )))
    .bind(workspace)
    .bind(scan)
    .bind(ids)
    .bind(ASKED.saturating_add(1))
    .bind(numbers)
    .fetch_all(&mut *c)
    .await?;
    let most = usize::try_from(ASKED).unwrap_or(usize::MAX);
    let more = asked.len() > most;
    asked.truncate(most);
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
    let rows = sqlx::query(sqlx::AssertSqlSafe(format!(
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
    .collect::<Result<_, sqlx::Error>>()?;
    Ok((rows, more))
}

/// When each of these claims was written: later than what it is of was
/// observed, since a result is asked about after it is published. Each is looked
/// up for itself: under row security no index is used for a list that is given
/// as text and read as ids, and all claims of everybody would be gone through.
pub(super) async fn written(
    c: &mut sqlx::PgConnection,
    claims: &[&str],
) -> Result<HashMap<String, String>, sqlx::Error> {
    sqlx::query(sqlx::AssertSqlSafe(format!(
        "SELECT one.claim_id::text AS claim_id, to_char(o.recorded_at AT TIME ZONE 'UTC', {TIME}) AS at FROM unnest($1::uuid[]) AS one(claim_id)
           CROSS JOIN LATERAL (SELECT o.recorded_at FROM nv_assurance_claims o WHERE o.claim_id = one.claim_id OFFSET 0) o"
    )))
    .bind(claims)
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
/// a finding only a record that names it is taken, and of a decision one that
/// says the same was decided: two may be made within one second.
pub(super) async fn recorded(
    c: &mut sqlx::PgConnection,
    [workspace, principal, asset]: [&str; 3],
    moments: &[Moment],
    finding: Option<&str>,
) -> Result<Vec<EventRow>, sqlx::Error> {
    let of = |value: fn(&Moment) -> &str| moments.iter().map(value).collect::<Vec<&str>>();
    sqlx::query(sqlx::AssertSqlSafe(format!(
        "SELECT m.node, e.* FROM unnest($4::text[], $5::text[]::timestamptz[], $6::text[], $8::text[]::timestamptz[], $9::text[]) WITH ORDINALITY AS m(node, at, stage, until, said, place)
          CROSS JOIN LATERAL (
            SELECT a.audit_id::text AS event_id, a.stage, a.decision, a.reason,
                   CASE WHEN a.actor_principal_id IS NULL THEN '{service}' WHEN a.actor_principal_id = $3::uuid THEN '{you}' ELSE '{member}' END AS actor,
                   to_char(a.at AT TIME ZONE 'UTC', {TIME}) AS at, a.advisories_begun, a.advisories_ended, a.claims_recalled, a.claims_restored, a.claims_changed
              FROM nv_asset_audit a
             WHERE a.workspace_id = $1::uuid AND a.at >= m.at AND a.at < LEAST(m.at + interval '5 seconds', m.until) AND a.asset_id = $2::uuid AND a.stage = m.stage
               AND (m.stage <> 'advisory' OR a.advisories_begun IS NOT NULL) AND (m.stage <> 'assurance' OR a.claims_changed IS NOT NULL)
               AND ($7::text IS NULL OR a.finding_id = $7) AND (m.said IS NULL OR a.reason = m.said)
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
    .bind(moments.iter().map(|one| one.said.as_deref()).collect::<Vec<_>>())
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
