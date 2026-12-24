//! What was claimed of a workspace's repositories, read for its owner (ADR-127):
//! each claim as it was made, on what evidence and resting on what, beside
//! whether it stands now, why, and what became of it.
//!
//! Whether a claim stands is kept as it was last decided. Where anything it
//! was decided from is another by now, for a second or because it could not be
//! decided again, a claim that stood is read as one that nobody asked about.

use std::collections::{HashMap, HashSet};

use nv_authority::assurance::State;
use nv_manifests::advisory;
use serde_json::{Value, json};
use sqlx::Row;
use sqlx::postgres::PgRow;

use crate::advisories::feed_now;
use crate::assets::Refused;
use crate::assurance::{
    Assurance, Assured, CHECKS_PER_ASSET, Change, ClaimView, Evidence, Named, Part, RecordView,
    facts,
};

/// The most repositories that one read tells of.
const MOST_ASSETS: i64 = 50;
/// The most claims of each: more than can stand, which are the checks its
/// records may claim and the two of its scans, so what is left out is only
/// ever what another took the place of.
const MOST_CLAIMS: i64 = CHECKS_PER_ASSET + 50;
/// The most parts of each that are told, by name.
const MOST_PARTS: i64 = 200;
/// The most changes of one claim that are told, the latest first, and the most
/// bytes of reasons that all of them hold.
const MOST_CHANGES: i64 = 20;
const MOST_BYTES: i64 = 1 << 20;

const TIME: &str = "'YYYY-MM-DD\"T\"HH24:MI:SS\"Z\"'";

fn part_of(row: &PgRow) -> Result<Part, sqlx::Error> {
    let kind: String = row.try_get("kind")?;
    Ok(Part {
        layer: row.try_get("layer")?,
        watched: advisory::covers(&kind),
        kind,
        name: row.try_get("name")?,
        version: row.try_get("version")?,
        found_in: row.try_get("found_in")?,
        observed_at: row.try_get("observed_at")?,
    })
}

fn because_of(row: &PgRow) -> Result<Value, sqlx::Error> {
    let text: Option<String> = row.try_get("because")?;
    Ok(text
        .and_then(|text| serde_json::from_str(&text).ok())
        .unwrap_or_else(|| json!([])))
}

fn claim_of(row: &PgRow) -> Result<ClaimView, sqlx::Error> {
    let record = match row.try_get::<Option<String>, _>("record_id")? {
        None => None,
        Some(record_id) => Some(RecordView {
            record_id,
            name: row.try_get("record_name")?,
            digest: row.try_get("digest")?,
            artifact: row.try_get("artifact")?,
            policy_id: row.try_get("policy_id")?,
            policy_version: row.try_get("policy_version")?,
            submitted_at: row.try_get("submitted_at")?,
            by_you: row.try_get("by_you")?,
        }),
    };
    Ok(ClaimView {
        claim_id: row.try_get("claim_id")?,
        key: row.try_get("key")?,
        title: row.try_get("title")?,
        scope: row.try_get("scope")?,
        outcome: row.try_get("outcome")?,
        revision: row.try_get("revision")?,
        engine: row.try_get("engine")?,
        engine_version: row.try_get("engine_version")?,
        engine_digest: row.try_get("engine_digest")?,
        observed_at: row.try_get("observed_at")?,
        fresh_until: row.try_get("fresh_until")?,
        evidence: Evidence {
            scan_id: row.try_get("scan_id")?,
            record,
        },
        rests_on: Vec::new(),
        state: row.try_get("state")?,
        since: row.try_get("since")?,
        because: because_of(row)?,
        replaced_by: row.try_get("replaced_by")?,
        changes: Vec::new(),
    })
}

/// The claims of these repositories, by repository: those nothing took the
/// place of, or every one.
async fn claims(
    c: &mut sqlx::PgConnection,
    [workspace, principal]: [&str; 2],
    assets: &[String],
    all: bool,
) -> Result<HashMap<String, Vec<ClaimView>>, sqlx::Error> {
    let rows = sqlx::query(sqlx::AssertSqlSafe(format!(
        "SELECT * FROM (
           SELECT o.asset_id::text AS asset_id, o.claim_id::text AS claim_id, o.key, o.title, o.scope, o.outcome, o.revision, o.engine, o.engine_version, o.engine_digest,
                  to_char(o.observed_at AT TIME ZONE 'UTC', {TIME}) AS observed_at, to_char(o.fresh_until AT TIME ZONE 'UTC', {TIME}) AS fresh_until,
                  o.scan_id::text AS scan_id, o.record_id::text AS record_id, p.name AS record_name, p.digest, p.artifact, p.policy_id, p.policy_version,
                  to_char(p.submitted_at AT TIME ZONE 'UTC', {TIME}) AS submitted_at, p.submitted_by = $2::uuid AS by_you,
                  t.state, to_char(t.since AT TIME ZONE 'UTC', {TIME}) AS since, t.because::text AS because, t.replaced_by::text AS replaced_by,
                  row_number() OVER (PARTITION BY o.asset_id ORDER BY t.state IS NOT DISTINCT FROM 'replaced', o.observed_at DESC, o.recorded_at DESC, o.key, o.claim_id) AS place
             FROM nv_assurance_claims o
             LEFT JOIN nv_assurance_records p ON p.record_id = o.record_id
             LEFT JOIN nv_assurance_standings t ON t.claim_id = o.claim_id
            WHERE o.workspace_id = $1::uuid AND o.asset_id = ANY($3::uuid[]) AND ($4 OR t.state IS DISTINCT FROM 'replaced')) told
          WHERE place <= $5 ORDER BY asset_id, place"
    )))
    .bind(workspace)
    .bind(principal)
    .bind(assets)
    .bind(all)
    .bind(MOST_CLAIMS.saturating_add(1))
    .fetch_all(&mut *c)
    .await?;
    let mut by_asset: HashMap<String, Vec<ClaimView>> = HashMap::new();
    for row in &rows {
        by_asset
            .entry(row.try_get("asset_id")?)
            .or_default()
            .push(claim_of(row)?);
    }
    Ok(by_asset)
}

/// What each claim rests on, by claim.
async fn rests(
    c: &mut sqlx::PgConnection,
    claims: &[&str],
) -> Result<HashMap<String, Vec<Part>>, sqlx::Error> {
    let rows = sqlx::query(sqlx::AssertSqlSafe(format!(
        "SELECT n.claim_id::text AS claim_id, n.layer, n.kind, n.name, o.version, o.found_in, to_char(p.observed_at AT TIME ZONE 'UTC', {TIME}) AS observed_at
           FROM nv_assurance_needs n JOIN nv_assurance_components o USING (record_id, layer, kind, name) JOIN nv_assurance_records p USING (record_id)
          WHERE n.claim_id = ANY($1::uuid[]) ORDER BY n.claim_id, n.layer, n.kind, n.name"
    )))
    .bind(claims)
    .fetch_all(&mut *c)
    .await?;
    let mut by_claim: HashMap<String, Vec<Part>> = HashMap::new();
    for row in &rows {
        by_claim
            .entry(row.try_get("claim_id")?)
            .or_default()
            .push(part_of(row)?);
    }
    Ok(by_claim)
}

/// What became of each claim, by claim, the latest first.
async fn changes(
    c: &mut sqlx::PgConnection,
    claims: &[&str],
) -> Result<HashMap<String, Vec<Change>>, sqlx::Error> {
    let rows = sqlx::query(sqlx::AssertSqlSafe(format!(
        "SELECT claim_id::text AS claim_id, seq, to_char(at AT TIME ZONE 'UTC', {TIME}) AS at, state, because, replaced_by::text AS replaced_by
           FROM (SELECT last.*, sum(octet_length(last.because)) OVER (ORDER BY last.at DESC, last.claim_id, last.seq DESC) AS bytes
                   FROM (SELECT h.claim_id, h.seq, h.at, h.state, h.because::text AS because, h.replaced_by,
                                row_number() OVER (PARTITION BY h.claim_id ORDER BY h.seq DESC) AS place
                           FROM nv_assurance_changes h WHERE h.claim_id = ANY($1::uuid[])) last
                  WHERE last.place <= $2) told
          WHERE bytes <= $3 ORDER BY claim_id, seq DESC"
    )))
    .bind(claims)
    .bind(MOST_CHANGES)
    .bind(MOST_BYTES)
    .fetch_all(&mut *c)
    .await?;
    let mut by_claim: HashMap<String, Vec<Change>> = HashMap::new();
    for row in &rows {
        by_claim
            .entry(row.try_get("claim_id")?)
            .or_default()
            .push(Change {
                seq: row.try_get("seq")?,
                at: row.try_get("at")?,
                state: row.try_get("state")?,
                because: because_of(row)?,
                replaced_by: row.try_get("replaced_by")?,
            });
    }
    Ok(by_claim)
}

/// The newest version seen of each part of each repository, whichever record
/// saw it, and the parts that nobody ever saw.
async fn parts(
    c: &mut sqlx::PgConnection,
    workspace: &str,
    assets: &[String],
) -> Result<HashMap<String, Vec<Part>>, sqlx::Error> {
    let rows = sqlx::query(sqlx::AssertSqlSafe(format!(
        "SELECT * FROM (
           SELECT seen.*, row_number() OVER (PARTITION BY asset_id ORDER BY kind, part, layer) AS place FROM (
             SELECT DISTINCT ON (o.asset_id, o.kind, o.part, o.layer) o.asset_id::text AS asset_id, o.layer, o.kind, o.part, o.name, o.version, o.found_in,
                    to_char(p.observed_at AT TIME ZONE 'UTC', {TIME}) AS observed_at
               FROM nv_assurance_components o JOIN nv_assurance_records p USING (record_id, asset_id)
              WHERE o.workspace_id = $1::uuid AND o.asset_id = ANY($2::uuid[])
              ORDER BY o.asset_id, o.kind, o.part, o.layer, o.version IS NULL, p.observed_at DESC, p.digest) seen) told
          WHERE place <= $3 ORDER BY asset_id, place"
    )))
    .bind(workspace)
    .bind(assets)
    .bind(MOST_PARTS.saturating_add(1))
    .fetch_all(&mut *c)
    .await?;
    let mut by_asset: HashMap<String, Vec<Part>> = HashMap::new();
    for row in &rows {
        by_asset
            .entry(row.try_get("asset_id")?)
            .or_default()
            .push(part_of(row)?);
    }
    Ok(by_asset)
}

/// The advisories that these reasons name.
fn advisories_in(because: &Value) -> impl Iterator<Item = String> {
    because
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|one| Some(one.get("advisory")?.as_str()?.to_owned()))
}

/// What these advisories say of themselves.
async fn named(
    c: &mut sqlx::PgConnection,
    ids: HashSet<String>,
) -> Result<Vec<Named>, sqlx::Error> {
    sqlx::query(
        "SELECT advisory_id, aliases, severity, summary, withdrawn IS NOT NULL AS withdrawn FROM nv_advisories WHERE advisory_id = ANY($1) ORDER BY advisory_id",
    )
    .bind(ids.into_iter().collect::<Vec<_>>())
    .fetch_all(&mut *c)
    .await?
    .iter()
    .map(|row| {
        Ok(Named {
            id: row.try_get("advisory_id")?,
            aliases: row.try_get("aliases")?,
            severity: row.try_get("severity")?,
            summary: row.try_get("summary")?,
            withdrawn: row.try_get("withdrawn")?,
        })
    })
    .collect()
}

/// Those of these repositories whose claims were not asked about with
/// everything as it is now.
async fn overdue(
    c: &mut sqlx::PgConnection,
    assets: &[String],
) -> Result<HashSet<String>, sqlx::Error> {
    sqlx::query(sqlx::AssertSqlSafe(facts()))
        .bind(assets)
        .fetch_all(&mut *c)
        .await?
        .iter()
        .filter_map(|row| match row.try_get("asked") {
            Ok(true) => None,
            Ok(false) => Some(row.try_get("asset_id")),
            Err(error) => Some(Err(error)),
        })
        .collect()
}

/// A claim that stood when it was last asked about, which was before something changed.
fn unasked(mut claim: ClaimView) -> ClaimView {
    if claim.state.as_deref() == Some(State::Current.code()) {
        claim.state = None;
        claim.since = None;
    }
    claim
}

/// The first `most` of `rows`, and whether there were more.
fn first<T>(mut rows: Vec<T>, most: i64) -> (Vec<T>, bool) {
    let most = usize::try_from(most).unwrap_or(usize::MAX);
    let more = rows.len() > most;
    rows.truncate(most);
    (rows, more)
}

pub(crate) async fn read(
    c: &mut sqlx::PgConnection,
    [workspace, principal]: [&str; 2],
    asset: Option<&str>,
) -> Result<Result<Assurance, Refused>, sqlx::Error> {
    let rows = sqlx::query(sqlx::AssertSqlSafe(format!(
        "SELECT r.asset_id::text AS asset_id, r.full_name, to_char(v.reviewed_at AT TIME ZONE 'UTC', {TIME}) AS reviewed_at,
                EXISTS (SELECT 1 FROM nv_asset_grants g WHERE g.asset_id = r.asset_id AND g.state = 'verified' AND g.expires_at > now()) AS access
           FROM nv_asset_repositories r LEFT JOIN nv_assurance_reviews v ON v.asset_id = r.asset_id
          WHERE r.workspace_id = $1::uuid AND r.asset_id = COALESCE($2::uuid, r.asset_id)
            AND ($2 IS NOT NULL OR EXISTS (SELECT 1 FROM nv_assurance_claims o WHERE o.asset_id = r.asset_id)
                 OR EXISTS (SELECT 1 FROM nv_assurance_records p WHERE p.asset_id = r.asset_id)
                 OR EXISTS (SELECT 1 FROM nv_code_scans s WHERE s.workspace_id = r.workspace_id AND s.asset_id = r.asset_id AND s.state = 'succeeded'))
          ORDER BY 4 DESC, r.full_name, r.asset_id LIMIT $3"
    )))
    .bind(workspace)
    .bind(asset)
    .bind(MOST_ASSETS.saturating_add(1))
    .fetch_all(&mut *c)
    .await?;
    if asset.is_some() && rows.is_empty() {
        return Ok(Err(Refused::Unknown));
    }
    let (rows, truncated) = first(rows, MOST_ASSETS);
    let assets: Vec<String> = rows
        .iter()
        .map(|row| row.try_get("asset_id"))
        .collect::<Result<_, _>>()?;

    let whole = asset.is_some();
    let mut claimed = claims(c, [workspace, principal], &assets, whole).await?;
    let ids: Vec<&str> = claimed
        .values()
        .flatten()
        .map(|one| one.claim_id.as_str())
        .collect();
    let mut rested = rests(c, &ids).await?;
    let mut became = if whole {
        changes(c, &ids).await?
    } else {
        HashMap::new()
    };
    for one in claimed.values_mut().flatten() {
        one.rests_on = rested.remove(&one.claim_id).unwrap_or_default();
        one.changes = became.remove(&one.claim_id).unwrap_or_default();
    }
    let mut ids: HashSet<String> = HashSet::new();
    for one in claimed.values().flatten() {
        ids.extend(advisories_in(&one.because));
        for change in &one.changes {
            ids.extend(advisories_in(&change.because));
        }
    }
    let advisories = named(c, ids).await?;
    let mut seen = parts(c, workspace, &assets).await?;
    let overdue = overdue(c, &assets).await?;

    let assets = rows
        .iter()
        .map(|row| {
            let asset_id: String = row.try_get("asset_id")?;
            let asked = !overdue.contains(&asset_id);
            let (claims, truncated) =
                first(claimed.remove(&asset_id).unwrap_or_default(), MOST_CLAIMS);
            let (parts, parts_truncated) =
                first(seen.remove(&asset_id).unwrap_or_default(), MOST_PARTS);
            let as_known = |claim| if asked { claim } else { unasked(claim) };
            Ok(Assured {
                full_name: row.try_get("full_name")?,
                access: row.try_get("access")?,
                asked,
                reviewed_at: row.try_get("reviewed_at")?,
                claims: claims.into_iter().map(as_known).collect(),
                parts,
                truncated,
                parts_truncated,
                asset_id,
            })
        })
        .collect::<Result<_, sqlx::Error>>()?;
    Ok(Ok(Assurance {
        feed: feed_now(c).await?,
        assets,
        advisories,
        truncated,
    }))
}
