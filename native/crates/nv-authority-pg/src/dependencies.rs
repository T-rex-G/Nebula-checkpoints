//! An asset's dependencies as its owner reads them (NX-6, ADR-114 §2, §4, §6).
//!
//! The latest succeeded scan's inventory, each component with what the
//! plane's own lookups for that scan said of it (advisories, licence,
//! registry), and the provenance and freshness of every lookup; and the
//! owner's consent to disclose the asset's package identifiers, given or
//! withdrawn, audited. Everything here is read from what the store holds:
//! nothing is asked of a third party.
use std::collections::HashMap;
use std::mem::take;

use serde::Serialize;
use sqlx::Row;
use sqlx::postgres::PgRow;

use crate::advisories::{Known, known_of};
use crate::assets::{AssetStore, Outcome, Refused, Scope, audit};
use crate::findings::{fit, size};
use crate::scans::standing;

const TIME: &str = "'YYYY-MM-DD\"T\"HH24:MI:SS\"Z\"'";

/// The sources an owner may name for an asset (044's consent check).
pub const SOURCES: [&str; 4] = ["osv", "deps_dev", "epss", "kev"];

/// How many questions of each kind a scan may ask: the plane's quotas, so a
/// component nobody asked about reads as quota-exhausted when the kind's
/// quota was spent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Quotas {
    pub osv_query: u32,
    pub licence: u32,
    pub registry: u32,
}

/// The owner's latest word on the asset: the sources named (none is a withdrawal).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Consent {
    pub sources: Vec<String>,
    pub registry: bool,
    pub decided_at: String,
    /// Whether the principal reading it gave it.
    pub by_you: bool,
}

/// The scan the inventory is of, with how complete it and the scan's coverage are.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct InventoryScan {
    pub scan_id: String,
    pub commit_sha: String,
    pub finished_at: String,
    /// The scan's own coverage said complete over an untruncated tree.
    pub coverage_complete: bool,
    pub coverage_limits: Vec<String>,
    /// Whether the worker published an inventory at all.
    pub inventory: bool,
    /// How many components the engine listed, and how many were kept (at most 5,000).
    pub listed: i64,
    pub kept: i64,
    pub published_at: Option<String>,
}

/// What one source said of one component, and which lookup said it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Check {
    /// `checked`, `unknown`, `unavailable`, `rate_limited`, `quota_exhausted`,
    /// `not_asked`, or `unsupported` (the plane never asks this kind about the ecosystem).
    pub status: &'static str,
    pub lookup_id: Option<String>,
    /// False when the answer left this component incomplete, or did not hold one result per subject.
    pub complete: bool,
}

/// One component of the inventory, in the engine's order.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Component {
    pub ordinal: i32,
    pub ecosystem: String,
    pub name: String,
    pub version: String,
    pub purl: Option<String>,
    /// `lock`, `pin` or `range`.
    pub source: String,
    pub direct: bool,
    pub dev: bool,
    /// The manifest or lockfile that named it.
    pub path: String,
    pub advisory: Check,
    /// The advisory ids OSV's answer named for this version.
    pub advisories: Vec<String>,
    pub licence: Check,
    pub registry: Check,
}

/// One question the scan asked, with its provenance and freshness.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Lookup {
    pub lookup_id: String,
    pub kind: String,
    pub source: String,
    /// `asking` (charged, never answered), `checked`, `unknown`, `unavailable` or `rate_limited`.
    pub status: String,
    pub from_cache: Option<bool>,
    pub asked_at: String,
    pub fetched_at: Option<String>,
    pub http_status: Option<i32>,
    pub answer_sha256: Option<String>,
    /// Until when the workspace's cache holds this very answer; none once it is replaced, evicted or was never kept.
    pub expires_at: Option<String>,
    pub fresh: bool,
    pub subjects: usize,
}

/// An asset's dependencies as the store holds them.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Dependencies {
    pub asset_id: String,
    pub full_name: String,
    pub consent: Option<Consent>,
    pub scan: Option<InventoryScan>,
    pub components: Vec<Component>,
    /// How many components' advisory check ended in each status, and how many answers were incomplete.
    pub coverage: HashMap<&'static str, usize>,
    pub lookups: Vec<Lookup>,
    /// What the deployment's own feed of advisories says of them (057): none before a scan succeeded.
    pub known: Option<Known>,
}

impl Dependencies {
    /// The answer cut to about `limit` bytes. The inventory and its lookups
    /// stay, and what the feed says of it is cut to the room they leave: the
    /// gravest matches are kept, and how many were judged says how many are
    /// not here. What ended is kept an eighth of that room, or what those leave.
    #[must_use]
    pub fn within(mut self, limit: usize) -> Self {
        let Some(known) = &mut self.known else {
            return self;
        };
        let (mut found, mut ended) = (take(&mut known.found), take(&mut known.ended));
        // What is told of the judgement itself stays, the places of what it left out among it, which may be every package.
        let room = limit.saturating_sub(size(&self));
        let kept = size(&ended).min(room / 8);
        fit(&mut found, room.saturating_sub(kept));
        fit(&mut ended, room.saturating_sub(size(&found)));
        let known = self.known.map(|known| Known {
            found,
            ended,
            ..known
        });
        Self { known, ..self }
    }
}

/// 044's advisory id grammar.
fn is_advisory_id(id: &str) -> bool {
    let mut bytes = id.bytes();
    (3..=64).contains(&id.len())
        && bytes.next().is_some_and(|b| b.is_ascii_alphabetic())
        && bytes.all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

/// A `PyPI` name as `PyPI` and deps.dev normalise it: lowercase, each run of `-_.` one `-`.
#[must_use]
pub fn pypi_name(name: &str) -> String {
    let mut out = String::new();
    for c in name.to_ascii_lowercase().chars() {
        if matches!(c, '-' | '_' | '.') {
            if !out.ends_with('-') {
                out.push('-');
            }
        } else {
            out.push(c);
        }
    }
    out
}

/// Whether the plane asks `kind` about a component of `ecosystem` at all (its
/// `build`); OSV knows every ecosystem the inventory holds (044).
#[must_use]
pub fn asked_about(kind: &str, ecosystem: &str) -> bool {
    match kind {
        "licence" => matches!(
            ecosystem,
            "npm" | "pypi" | "go" | "maven" | "cargo" | "nuget" | "rubygems"
        ),
        "registry" => matches!(ecosystem, "npm" | "pypi"),
        _ => true,
    }
}

/// A lookup's subject in the one spelling two of the same package version
/// share. The engine asks once about `PyYAML` and `pyyaml`, which `PyPI` holds
/// to be one name (as `NuGet` does any case), and publishes a component and a
/// finding for each. Another registry's names are exact, so two that differ in
/// case are two packages. Every subject is compared in this spelling.
pub(crate) fn one_spelling(subject: &str) -> String {
    match subject.split_once('/') {
        Some(("pypi", rest)) => match rest.rsplit_once('@') {
            Some((name, version)) => format!("pypi/{}@{version}", pypi_name(name)),
            None => format!("pypi/{}", pypi_name(rest)),
        },
        Some(("nuget", rest)) => format!("nuget/{}", rest.to_ascii_lowercase()),
        _ => subject.to_owned(),
    }
}

/// Subjects as a lookup's row holds them, each in its [`one_spelling`].
pub(crate) fn one_spelling_each(subjects: &[String]) -> Vec<String> {
    subjects.iter().map(|one| one_spelling(one)).collect()
}

/// The subject each kind's lookup names a component by, in its [`one_spelling`].
pub(crate) fn subject_keys(ecosystem: &str, name: &str, version: &str) -> [String; 3] {
    let licence_version = if ecosystem == "go" && !version.starts_with('v') {
        format!("v{version}")
    } else {
        version.to_owned()
    };
    [
        format!("{ecosystem}/{name}@{version}"),
        format!("{ecosystem}/{name}@{licence_version}"),
        format!("{ecosystem}/{name}"),
    ]
    .map(|subject| one_spelling(&subject))
}

/// The advisory ids an OSV batch answer names, per result in order; `None`
/// when the body holds no list of results. The store keeps them only when
/// there is one result per subject (044).
pub(crate) fn advisories_of(body: &str) -> Option<Vec<Vec<String>>> {
    let value: serde_json::Value = serde_json::from_str(body).ok()?;
    let results = value.get("results")?.as_array()?;
    Some(
        results
            .iter()
            .map(|result| {
                let mut ids: Vec<String> = result
                    .get("vulns")
                    .and_then(serde_json::Value::as_array)
                    .into_iter()
                    .flatten()
                    .filter_map(|v| v.get("id").and_then(serde_json::Value::as_str))
                    .filter(|id| is_advisory_id(id))
                    .map(str::to_owned)
                    .collect();
                ids.sort();
                ids.dedup();
                ids
            })
            .collect(),
    )
}

/// Holds the asset's consent until the transaction ends: alone, to give or
/// withdraw it; shared, by a lookup charged or recorded under it. A
/// withdrawal therefore commits wholly before a charge reads it, or after.
pub(crate) async fn hold_consent(
    c: &mut sqlx::PgConnection,
    asset: &str,
    alone: bool,
) -> Result<(), sqlx::Error> {
    sqlx::query(if alone {
        "SELECT pg_advisory_xact_lock(hashtext('nv.dependency-consent'), hashtext($1::uuid::text))"
    } else {
        "SELECT pg_advisory_xact_lock_shared(hashtext('nv.dependency-consent'), hashtext($1::uuid::text))"
    })
    .bind(asset)
    .execute(&mut *c)
    .await?;
    Ok(())
}

/// Whether the asset's latest consent names `source`; none given names none.
pub(crate) async fn consented(
    c: &mut sqlx::PgConnection,
    workspace: &str,
    asset: &str,
    source: &str,
) -> Result<bool, sqlx::Error> {
    let named: Option<bool> = sqlx::query_scalar(
        "SELECT CASE WHEN $3 = 'registry' THEN registry ELSE $3 = ANY(sources) END
           FROM nv_asset_dependency_consents
          WHERE workspace_id = $1::uuid AND asset_id = $2::uuid
          ORDER BY decided_at DESC, consent_id DESC LIMIT 1",
    )
    .bind(workspace)
    .bind(asset)
    .bind(source)
    .fetch_optional(&mut *c)
    .await?;
    Ok(named == Some(true))
}

struct Asked {
    lookup: Lookup,
    /// Asked by the attempt that succeeded. One charged before 046 names no
    /// attempt: it is that attempt's only when the scan had no other.
    current: bool,
    subjects: Vec<String>,
    incomplete: Vec<String>,
    /// What an OSV batch answer named per subject, as recorded with the lookup.
    advisories: Option<Vec<Vec<String>>>,
}

fn asked_of(row: &PgRow) -> Result<Asked, sqlx::Error> {
    let subjects = one_spelling_each(&row.try_get::<Vec<String>, _>("subjects")?);
    let advisories: Option<String> = row.try_get("advisories")?;
    Ok(Asked {
        advisories: advisories.and_then(|ids| serde_json::from_str(&ids).ok()),
        lookup: Lookup {
            lookup_id: row.try_get("lookup_id")?,
            kind: row.try_get("kind")?,
            source: row.try_get("source")?,
            status: row.try_get("status")?,
            from_cache: row.try_get("from_cache")?,
            asked_at: row.try_get("asked_at")?,
            fetched_at: row.try_get("fetched_at")?,
            http_status: row.try_get("http_status")?,
            answer_sha256: row.try_get("body_sha256")?,
            expires_at: row.try_get("expires_at")?,
            fresh: row.try_get("fresh")?,
            subjects: subjects.len(),
        },
        current: row.try_get("current")?,
        subjects,
        incomplete: one_spelling_each(&row.try_get::<Vec<String>, _>("incomplete")?),
    })
}

/// A component's check by one kind: the latest lookup naming it, or why none did.
fn check(
    asked: &[Asked],
    by_subject: &HashMap<(&str, &str), usize>,
    kind: &str,
    ecosystem: &str,
    key: &str,
    quota: u32,
) -> Check {
    let Some(one) = by_subject.get(&(kind, key)).and_then(|&i| asked.get(i)) else {
        // As ask_lookup counts it: what this attempt asked, and what any attempt sent out.
        let spent = |counts: fn(&Asked) -> bool| {
            let spent = asked
                .iter()
                .filter(|one| one.lookup.kind == kind && counts(one))
                .count();
            u32::try_from(spent).unwrap_or(u32::MAX) >= quota
        };
        return Check {
            status: if !asked_about(kind, ecosystem) {
                "unsupported"
            } else if spent(|one| one.current) || spent(|one| one.lookup.from_cache != Some(true)) {
                "quota_exhausted"
            } else {
                "not_asked"
            },
            lookup_id: None,
            complete: false,
        };
    };
    let status = match one.lookup.status.as_str() {
        "checked" => "checked",
        "unknown" => "unknown",
        "rate_limited" => "rate_limited",
        // 'asking': charged, and the answer never recorded.
        _ => "unavailable",
    };
    Check {
        status,
        lookup_id: Some(one.lookup.lookup_id.clone()),
        complete: status == "checked" && !one.incomplete.iter().any(|s| s == key),
    }
}

fn consent_of(row: &PgRow) -> Result<Consent, sqlx::Error> {
    Ok(Consent {
        sources: row.try_get("sources")?,
        registry: row.try_get("registry")?,
        decided_at: row.try_get("decided_text")?,
        by_you: row.try_get("by_you")?,
    })
}

fn consent_query(filter: &str) -> String {
    format!(
        "SELECT sources, registry, to_char(decided_at AT TIME ZONE 'UTC', {TIME}) AS decided_text,
                decided_by = $3::uuid AS by_you
           FROM nv_asset_dependency_consents
          WHERE workspace_id = $1::uuid AND asset_id = $2::uuid AND {filter}
          ORDER BY decided_at DESC, consent_id DESC LIMIT 1"
    )
}

#[allow(clippy::too_many_lines)] // one read per table, in the order the answer is built
async fn read(
    c: &mut sqlx::PgConnection,
    [workspace, principal, asset]: [&str; 3],
    quotas: Quotas,
) -> Result<Result<Dependencies, Refused>, sqlx::Error> {
    let Some(full_name): Option<String> = sqlx::query_scalar(
        "SELECT full_name FROM nv_asset_repositories WHERE workspace_id = $1::uuid AND asset_id = $2::uuid",
    )
    .bind(workspace)
    .bind(asset)
    .fetch_optional(&mut *c)
    .await?
    else {
        return Ok(Err(Refused::Unknown));
    };
    let consent = sqlx::query(sqlx::AssertSqlSafe(consent_query("true")))
        .bind(workspace)
        .bind(asset)
        .bind(principal)
        .fetch_optional(&mut *c)
        .await?
        .as_ref()
        .map(consent_of)
        .transpose()?;
    let mut answer = Dependencies {
        asset_id: asset.to_owned(),
        full_name,
        consent,
        scan: None,
        components: Vec::new(),
        coverage: HashMap::new(),
        lookups: Vec::new(),
        known: None,
    };
    let Some(scan) = sqlx::query(sqlx::AssertSqlSafe(format!(
        "SELECT s.scan_id::text AS scan_id, s.commit_sha, to_char(s.finished_at AT TIME ZONE 'UTC', {TIME}) AS finished_text,
                COALESCE(s.coverage -> 'complete' = 'true'::jsonb AND s.coverage -> 'treeTruncated' = 'false'::jsonb, false) AS coverage_complete,
                ARRAY(SELECT jsonb_array_elements_text(CASE WHEN jsonb_typeof(s.coverage -> 'limits') = 'array'
                                                            THEN s.coverage -> 'limits' ELSE '[]'::jsonb END)) AS limits,
                i.attempt, COALESCE(i.listed, 0)::int8 AS listed, COALESCE(i.kept, 0)::int8 AS kept,
                to_char(i.published_at AT TIME ZONE 'UTC', {TIME}) AS published_text
           FROM nv_code_scans s
           -- The succeeded attempt's own inventory: one a lapsed attempt published is not it.
           LEFT JOIN nv_code_scan_inventories i ON i.workspace_id = s.workspace_id AND i.scan_id = s.scan_id AND i.attempt = s.attempts
          WHERE s.workspace_id = $1::uuid AND s.asset_id = $2::uuid AND s.state = 'succeeded'
          ORDER BY s.finished_at DESC, s.scan_id LIMIT 1"
    )))
    .bind(workspace)
    .bind(asset)
    .fetch_optional(&mut *c)
    .await?
    else {
        return Ok(Ok(answer));
    };
    let scan_id: String = scan.try_get("scan_id")?;
    let attempt: Option<i32> = scan.try_get("attempt")?;
    answer.scan = Some(InventoryScan {
        scan_id: scan_id.clone(),
        commit_sha: scan.try_get("commit_sha")?,
        finished_at: scan.try_get("finished_text")?,
        coverage_complete: scan.try_get("coverage_complete")?,
        coverage_limits: scan.try_get("limits")?,
        inventory: attempt.is_some(),
        listed: scan.try_get("listed")?,
        kept: scan.try_get("kept")?,
        published_at: scan.try_get("published_text")?,
    });
    let asked = sqlx::query(sqlx::AssertSqlSafe(format!(
        "SELECT l.lookup_id::text AS lookup_id, l.kind, l.source, l.status, l.from_cache, l.http_status, l.body_sha256,
                l.subjects, l.incomplete, l.advisories::text AS advisories,
                to_char(l.asked_at AT TIME ZONE 'UTC', {TIME}) AS asked_at,
                to_char(l.fetched_at AT TIME ZONE 'UTC', {TIME}) AS fetched_at,
                to_char(k.expires_at AT TIME ZONE 'UTC', {TIME}) AS expires_at,
                COALESCE(k.expires_at > clock_timestamp(), false) AS fresh,
                CASE WHEN l.attempt IS NULL THEN s.attempts = 1 ELSE l.attempt = s.attempts END AS current
           FROM nv_code_scan_lookups l
           JOIN nv_code_scans s ON s.scan_id = l.scan_id
           LEFT JOIN nv_dependency_lookup_cache k
             ON k.workspace_id = $2::uuid AND k.source = l.source AND k.request_key = l.request_key
            AND k.body_sha256 = l.body_sha256
          WHERE l.scan_id = $1::uuid AND l.workspace_id = $2::uuid
          ORDER BY l.asked_at, l.lookup_id"
    )))
    .bind(&scan_id)
    .bind(workspace)
    .fetch_all(&mut *c)
    .await?
    .iter()
    .map(asked_of)
    .collect::<Result<Vec<_>, _>>()?;
    // The succeeded attempt's latest lookup of each kind naming a subject
    // speaks for it, its status and what it named alike: an earlier answer
    // does not stand in for one that went unanswered since.
    let mut by_subject: HashMap<(&str, &str), usize> = HashMap::new();
    for (i, one) in asked.iter().enumerate().filter(|(_, one)| one.current) {
        for subject in &one.subjects {
            by_subject.insert((one.lookup.kind.as_str(), subject.as_str()), i);
        }
    }
    // What an OSV batch answer named, as recorded with the scan's own
    // lookup: a later answer in the cache, or none, changes nothing.
    let named = |subject: &str| -> Option<Vec<String>> {
        let one = asked.get(*by_subject.get(&("osv_query", subject))?)?;
        let at = one.subjects.iter().position(|s| s == subject)?;
        one.advisories.as_ref()?.get(at).cloned()
    };
    if let Some(attempt) = attempt {
        let rows = sqlx::query(
            "SELECT ordinal, ecosystem, name, version, purl, source, direct, dev, path
               FROM nv_code_scan_components WHERE scan_id = $1::uuid AND attempt = $2 ORDER BY ordinal",
        )
        .bind(&scan_id)
        .bind(attempt)
        .fetch_all(&mut *c)
        .await?;
        for row in &rows {
            let (ecosystem, name, version): (String, String, String) = (
                row.try_get("ecosystem")?,
                row.try_get("name")?,
                row.try_get("version")?,
            );
            let [osv, licence_key, registry_key] = subject_keys(&ecosystem, &name, &version);
            let mut advisory = check(
                &asked,
                &by_subject,
                "osv_query",
                &ecosystem,
                &osv,
                quotas.osv_query,
            );
            let licence = check(
                &asked,
                &by_subject,
                "licence",
                &ecosystem,
                &licence_key,
                quotas.licence,
            );
            let registry = check(
                &asked,
                &by_subject,
                "registry",
                &ecosystem,
                &registry_key,
                quotas.registry,
            );
            let advisories = named(&osv);
            advisory.complete &= advisories.is_some();
            let advisories = advisories.unwrap_or_default();
            let mut count = |status: &'static str| {
                let n = answer.coverage.entry(status).or_default();
                *n = n.saturating_add(1);
            };
            count(advisory.status);
            if advisory.status == "checked" && !advisory.complete {
                count("incomplete");
            }
            answer.components.push(Component {
                ordinal: row.try_get("ordinal")?,
                ecosystem,
                name,
                version,
                purl: row.try_get("purl")?,
                source: row.try_get("source")?,
                direct: row.try_get("direct")?,
                dev: row.try_get("dev")?,
                path: row.try_get("path")?,
                advisory,
                advisories,
                licence,
                registry,
            });
        }
    }
    answer.lookups = asked.into_iter().map(|one| one.lookup).collect();
    answer.known = Some(known_of(c, [workspace, asset, &scan_id]).await?);
    Ok(Ok(answer))
}

impl AssetStore {
    /// An asset's dependencies: its owner's consent and its latest succeeded
    /// scan's inventory, each component with its lookups' statuses.
    ///
    /// # Errors
    ///
    /// Any [`crate::StoreError`].
    pub async fn dependencies(
        &self,
        principal: &str,
        workspace: &str,
        asset_id: &str,
        quotas: Quotas,
    ) -> Outcome<Dependencies> {
        let (w, p, a) = (
            workspace.to_owned(),
            principal.to_owned(),
            asset_id.to_owned(),
        );
        self.snapshot(
            Scope::Owner {
                principal,
                workspace,
            },
            move |c| Box::pin(async move { read(c, [&w, &p, &a], quotas).await }),
        )
        .await
    }

    /// Records an owner's consent to disclose the asset's package identifiers
    /// to `sources` (and, apart, to the public registries); no source and no
    /// registry is a withdrawal. The plane has checked `sources`.
    ///
    /// # Errors
    ///
    /// Any [`crate::StoreError`].
    pub async fn consent_dependencies(
        &self,
        principal: &str,
        workspace: &str,
        asset_id: &str,
        (sources, registry): (Vec<String>, bool),
        correlation: &str,
    ) -> Outcome<Consent> {
        let owned = (
            workspace.to_owned(),
            principal.to_owned(),
            asset_id.to_owned(),
            correlation.to_owned(),
        );
        self.transact(Scope::Owner { principal, workspace }, move |c| {
            Box::pin(async move {
                let (w, p, a, k) = owned;
                let known: bool = sqlx::query_scalar(
                    "SELECT EXISTS (SELECT 1 FROM nv_asset_repositories WHERE workspace_id = $1::uuid AND asset_id = $2::uuid)",
                )
                .bind(&w)
                .bind(&a)
                .fetch_one(&mut *c)
                .await?;
                if !known {
                    return Ok(Err(Refused::Unknown));
                }
                hold_consent(c, &a, true).await?;
                // The time it was decided is read under the lock, so the latest is the last to commit.
                let consent_id: String = sqlx::query_scalar(
                    "INSERT INTO nv_asset_dependency_consents(consent_id, workspace_id, asset_id, sources, registry, decided_by, decided_at)
                     VALUES (gen_random_uuid(), $1::uuid, $2::uuid, $3::text[], $4, $5::uuid, clock_timestamp())
                     RETURNING consent_id::text",
                )
                .bind(&w)
                .bind(&a)
                .bind(&sources)
                .bind(registry)
                .bind(&p)
                .fetch_one(&mut *c)
                .await?;
                // The owner's standing, held, read after the insert: a suspension
                // or removal that committed first refuses this and undoes it.
                if standing(c, &w, &p).await?.as_deref() != Some("owner") {
                    return Ok(Err(Refused::NotOwner));
                }
                let reason = if sources.is_empty() && !registry {
                    "withdrawn"
                } else {
                    "granted"
                };
                audit(
                    c,
                    Some(&w),
                    "dependency_consent",
                    "record",
                    reason,
                    &k,
                    Some(&p),
                    None,
                    Some(&a),
                )
                .await?;
                let row = sqlx::query(sqlx::AssertSqlSafe(consent_query("consent_id = $4::uuid")))
                    .bind(&w)
                    .bind(&a)
                    .bind(&p)
                    .bind(&consent_id)
                    .fetch_one(&mut *c)
                    .await?;
                Ok(Ok(consent_of(&row)?))
            })
        })
        .await
    }
}

#[cfg(test)]
mod tests {
    use super::{advisories_of, is_advisory_id, one_spelling, pypi_name, subject_keys};

    #[test]
    fn subjects_are_named_as_the_plane_names_them() {
        assert_eq!(
            subject_keys("pypi", "Foo_Bar.baz", "1.0"),
            [
                "pypi/foo-bar-baz@1.0",
                "pypi/foo-bar-baz@1.0",
                "pypi/foo-bar-baz"
            ]
        );
        assert_eq!(
            subject_keys("nuget", "Newtonsoft.Json", "13.0.1")[0],
            "nuget/newtonsoft.json@13.0.1"
        );
        for exact in [
            "npm/JSONStream@1.3.5",
            "maven/org.Acme:Lib@1.0",
            "GHSA-35jh-r3h4-6jhm",
        ] {
            assert_eq!(one_spelling(exact), exact);
        }
        assert_eq!(subject_keys("go", "x", "1.2.3")[1], "go/x@v1.2.3");
        assert_eq!(
            subject_keys("npm", "@a/b", "4.17.20")[0],
            "npm/@a/b@4.17.20"
        );
        assert_eq!(pypi_name("A--b__c"), "a-b-c");
    }

    #[test]
    fn an_osv_batch_answer_names_advisories_per_subject() {
        let body = r#"{"results":[{"vulns":[{"id":"GHSA-35jh-r3h4-6jhm"},{"id":"x"},{"id":"GHSA-35jh-r3h4-6jhm"}]},{}]}"#;
        assert_eq!(
            advisories_of(body),
            Some(vec![vec!["GHSA-35jh-r3h4-6jhm".to_owned()], Vec::new()])
        );
        assert_eq!(advisories_of(r#"{"vulns":[]}"#), None, "no results, none");
        assert_eq!(advisories_of("not json"), None);
        assert!(
            is_advisory_id("CVE-2021-23337") && !is_advisory_id("1abc") && !is_advisory_id("ab")
        );
    }
}
