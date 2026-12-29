//! What was claimed of a workspace's repositories, read for its owner (ADR-127):
//! each claim as it was made, on what evidence and resting on what, beside
//! whether it stands now, why, and what became of it.
//!
//! Whether a claim stands is kept as it was last decided. Where anything it
//! was decided from is another by now, for a second or because it could not be
//! decided again, a claim that stood is read as one that nobody asked about.

use std::collections::{HashMap, HashSet};

use nv_authority::assurance::{Outcome as Came, State};
use nv_manifests::advisory;
use serde_json::{Value, json};
use sqlx::Row;
use sqlx::postgres::PgRow;

use crate::advisories::feed_now;
use crate::assets::Refused;
use crate::assurance::{
    ACCESS, Assurance, Assured, CHECKS_PER_ASSET, Change, ClaimView, DEPENDENCIES, Evidence, Named,
    OF_THESE, Part, RecordView, SignatureView, facts, newest_claims,
};
use crate::findings::size;
use crate::provenance::{COUNTS, heeded, signature_of, unsaid};
use crate::told::advisories_in;

/// The most repositories that one read tells of.
const MOST_ASSETS: i64 = 50;
/// The most claims of each: more than can stand, which are the checks its
/// records may claim, those that somebody signed and the others, and the three
/// of its scans. So what is left out is only ever what another took the place of.
const MOST_CLAIMS: i64 = 2 * CHECKS_PER_ASSET + 50;
/// How many repositories' claims are read at once, and after how many bytes of
/// them no more are: about what one answer may hold.
const READ_AT_ONCE: usize = 10;
const MOST_TOLD: usize = 4 << 20;
/// The most parts of one that are told, by name.
const MOST_PARTS: i64 = 200;
/// The most changes of one claim that are told, the latest first, and the most
/// bytes of reasons that all of them hold.
pub(crate) const MOST_CHANGES: i64 = 20;
const MOST_BYTES: i64 = 1 << 20;

const TIME: &str = "'YYYY-MM-DD\"T\"HH24:MI:SS\"Z\"'";

fn part_of(row: &PgRow) -> Result<Part, sqlx::Error> {
    let kind: String = row.try_get("kind")?;
    Ok(Part {
        layer: row.try_get("layer")?,
        watched: advisory::covers(&kind),
        kind,
        name: row.try_get("name")?,
        part: row.try_get("part")?,
        version: row.try_get("version")?,
        found_in: row.try_get("found_in")?,
        observed_at: row.try_get("observed_at")?,
        signed: row.try_get("signed")?,
    })
}

fn because_of(row: &PgRow) -> Result<Value, sqlx::Error> {
    let text: Option<String> = row.try_get("because")?;
    Ok(text
        .and_then(|text| serde_json::from_str(&text).ok())
        .unwrap_or_else(|| json!([])))
}

fn signature(row: &PgRow) -> Result<Option<SignatureView>, sqlx::Error> {
    let Some(signer) = row.try_get("signer")? else {
        return Ok(None);
    };
    Ok(Some(SignatureView {
        signer,
        key_id: row.try_get("key_id")?,
        received_at: row.try_get("received_at")?,
        standing: row.try_get("standing")?,
        since: row.try_get("standing_since")?,
        revoked_since: row.try_get("revoked_since")?,
        revoked_why: row.try_get("revoked_why")?,
    }))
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
            revision_scanned: false,
            signature: signature(row)?,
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

/// The claims of these repositories, by repository: the one of each check that
/// is asked about, or every one.
async fn claims(
    c: &mut sqlx::PgConnection,
    [workspace, principal]: [&str; 2],
    assets: &[String],
    all: bool,
) -> Result<HashMap<String, Vec<ClaimView>>, sqlx::Error> {
    let of = "unnest($3::uuid[])";
    let [found, these, by] = if all {
        let every = format!("{of} AS one(asset_id)");
        [String::new(), every, "c.asset_id = one.asset_id".to_owned()]
    } else {
        let first = "c.claim_id = newest.claim_id".to_owned();
        [newest_claims(of), "newest".to_owned(), first]
    };
    // Looked up for each: joined, all claims of everybody may seem as cheap to go through as these few to find.
    let from = format!(
        "{these} CROSS JOIN LATERAL (SELECT * FROM nv_assurance_claims c WHERE {by} OFFSET 0) o"
    );
    let rows = sqlx::query(sqlx::AssertSqlSafe(format!(
        "{found}SELECT told.*, signature.signer, signature.key_id, to_char(signature.received_at AT TIME ZONE 'UTC', {TIME}) AS received_at,
                CASE WHEN gone.silent THEN 'unsaid' ELSE signature.standing END AS standing,
                to_char((CASE WHEN gone.silent THEN file.read_at ELSE signature.since END) AT TIME ZONE 'UTC', {TIME}) AS standing_since,
                to_char(signature.revoked_since AT TIME ZONE 'UTC', {TIME}) AS revoked_since, signature.revoked_why FROM (
           SELECT o.asset_id::text AS asset_id, o.claim_id::text AS claim_id, o.key, o.title, o.scope, o.outcome, o.revision, o.engine, o.engine_version, o.engine_digest,
                  to_char(o.observed_at AT TIME ZONE 'UTC', {TIME}) AS observed_at, to_char(o.fresh_until AT TIME ZONE 'UTC', {TIME}) AS fresh_until,
                  o.scan_id::text AS scan_id, o.record_id::text AS record_id, o.record_id AS record, o.signed, p.name AS record_name, p.digest, p.artifact, p.policy_id, p.policy_version,
                  to_char(p.submitted_at AT TIME ZONE 'UTC', {TIME}) AS submitted_at, p.submitted_by = $2::uuid AS by_you,
                  t.state, to_char(t.since AT TIME ZONE 'UTC', {TIME}) AS since, t.because::text AS because, t.replaced_by::text AS replaced_by,
                  row_number() OVER (PARTITION BY o.asset_id ORDER BY t.state IS NOT DISTINCT FROM 'replaced', o.observed_at DESC, o.recorded_at DESC, o.key, o.claim_id) AS place
             FROM {from}
             LEFT JOIN LATERAL (SELECT * FROM nv_assurance_records r WHERE r.record_id = o.record_id OFFSET 0) p ON true
             LEFT JOIN LATERAL (SELECT * FROM nv_assurance_standings s WHERE s.claim_id = o.claim_id OFFSET 0) t ON true
            WHERE o.workspace_id = $1::uuid) told
          CROSS JOIN (SELECT {} AS unsaid, (SELECT q.read_at FROM nv_provenance_trust q) AS read_at) file
           LEFT JOIN LATERAL ({}) signature ON told.signed
          CROSS JOIN LATERAL (SELECT file.unsaid AND signature.standing = 'trusted' AS silent) gone
          WHERE place <= $4 ORDER BY asset_id, place",
        unsaid(),
        // By the id itself: under row security a text that is made one again is looked for in the rows of everybody.
        signature_of("told.record")
    )))
    .bind(workspace)
    .bind(principal)
    .bind(assets)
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
    own_scans(c, workspace, &mut by_asset).await?;
    Ok(by_asset)
}

/// Says of each record whether this service scanned the commit that it names,
/// in the same repository. It is asked for as the record is read, since that
/// scan may be of any time after it, and once for all of these repositories,
/// since each has more scans than its records name commits.
async fn own_scans(
    c: &mut sqlx::PgConnection,
    workspace: &str,
    claimed: &mut HashMap<String, Vec<ClaimView>>,
) -> Result<(), sqlx::Error> {
    let (assets, commits): (HashSet<&str>, HashSet<&str>) = claimed
        .iter()
        .flat_map(|(asset, claims)| claims.iter().map(move |one| (asset.as_str(), one)))
        .filter(|(_, one)| one.evidence.record.is_some())
        .map(|(asset, one)| (asset, one.revision.as_str()))
        .unzip();
    if assets.is_empty() {
        return Ok(());
    }
    let scanned: HashSet<(String, String)> = sqlx::query(
        "SELECT DISTINCT asset_id::text AS asset_id, commit_sha FROM nv_code_scans
          WHERE workspace_id = $1::uuid AND asset_id = ANY($2::uuid[]) AND commit_sha = ANY($3) AND state = 'succeeded'",
    )
    .bind(workspace)
    .bind(assets.into_iter().collect::<Vec<_>>())
    .bind(commits.into_iter().collect::<Vec<_>>())
    .fetch_all(&mut *c)
    .await?
    .iter()
    .map(|row| Ok((row.try_get("asset_id")?, row.try_get("commit_sha")?)))
    .collect::<Result<_, sqlx::Error>>()?;
    for (asset, claims) in claimed {
        for one in claims {
            if let Some(record) = &mut one.evidence.record {
                record.revision_scanned = scanned.contains(&(asset.clone(), one.revision.clone()));
            }
        }
    }
    Ok(())
}

/// What each claim rests on, by claim.
async fn rests(
    c: &mut sqlx::PgConnection,
    claims: &[&str],
) -> Result<HashMap<String, Vec<Part>>, sqlx::Error> {
    let rows = sqlx::query(sqlx::AssertSqlSafe(format!(
        "SELECT n.claim_id::text AS claim_id, n.layer, n.kind, n.name, o.part, o.version, o.found_in, to_char(p.observed_at AT TIME ZONE 'UTC', {TIME}) AS observed_at,
                {COUNTS} AND NOT {} AS signed
           FROM unnest($1::uuid[]) AS one(claim_id) JOIN nv_assurance_needs n USING (claim_id)
           JOIN nv_assurance_components o USING (record_id, layer, kind, name) JOIN nv_assurance_records p USING (record_id)
          ORDER BY n.claim_id, n.layer, n.kind, n.name",
        unsaid()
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
                   FROM unnest($1::uuid[]) AS one(claim_id) CROSS JOIN LATERAL (
                          SELECT h.claim_id, h.seq, h.at, h.state, h.because::text AS because, h.replaced_by
                            FROM nv_assurance_changes h WHERE h.claim_id = one.claim_id ORDER BY h.seq DESC LIMIT $2) last) told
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

/// The newest version seen of each part of a repository, whichever record saw
/// it, and the parts that nobody ever saw. What a key saw that is taken back is
/// nobody's word, and takes no room of what is.
async fn parts(
    c: &mut sqlx::PgConnection,
    [workspace, asset]: [&str; 2],
) -> Result<Vec<Part>, sqlx::Error> {
    // The first parts by name are found one after the other in their index, each at its next: what its records hold is
    // never read whole, however many of them there are. So each is asked by itself whether its record is heeded (`OFFSET 0`).
    let heeded = heeded("p");
    let is_heeded = format!(
        "CROSS JOIN LATERAL (SELECT 1 FROM nv_assurance_records p WHERE p.record_id = o.record_id AND {heeded} OFFSET 0) heeded"
    );
    sqlx::query(sqlx::AssertSqlSafe(format!(
        "WITH RECURSIVE part AS (
           (SELECT o.layer, o.kind, o.part, 1 AS place FROM nv_assurance_components o {is_heeded}
             WHERE o.workspace_id = $1::uuid AND o.asset_id = $2::uuid ORDER BY o.kind, o.part, o.layer LIMIT 1)
           UNION ALL
           SELECT next.*, part.place + 1 FROM part CROSS JOIN LATERAL (
             SELECT o.layer, o.kind, o.part FROM nv_assurance_components o {is_heeded}
              WHERE o.workspace_id = $1::uuid AND o.asset_id = $2::uuid AND (o.kind, o.part, o.layer) > (part.kind, part.part, part.layer)
              ORDER BY o.kind, o.part, o.layer LIMIT 1) next
            WHERE part.place < $3)
         SELECT part.layer, part.kind, part.part, seen.name, seen.version, seen.found_in, to_char(seen.observed_at AT TIME ZONE 'UTC', {TIME}) AS observed_at, seen.signed
           FROM part CROSS JOIN LATERAL (
             SELECT o.name, o.version, o.found_in, p.observed_at, {COUNTS} AND NOT {} AS signed
               FROM nv_assurance_components o JOIN nv_assurance_records p USING (record_id, asset_id)
              WHERE o.asset_id = $2::uuid AND o.layer = part.layer AND o.kind = part.kind AND o.part = part.part AND {heeded}
              ORDER BY o.version IS NULL, p.observed_at DESC, p.digest LIMIT 1) seen
          ORDER BY part.place",
        unsaid()
    )))
    .bind(workspace)
    .bind(asset)
    .bind(i32::try_from(MOST_PARTS.saturating_add(1)).unwrap_or(i32::MAX))
    .fetch_all(&mut *c)
    .await?
    .iter()
    .map(part_of)
    .collect()
}

/// What these advisories say of themselves, as the workspace was told last.
async fn named(
    c: &mut sqlx::PgConnection,
    workspace: &str,
    ids: HashSet<String>,
) -> Result<Vec<Named>, sqlx::Error> {
    sqlx::query(
        "SELECT advisory_id, aliases, severity, summary, withdrawn IS NOT NULL AS withdrawn FROM nv_workspace_advisories
          WHERE workspace_id = $1::uuid AND advisory_id = ANY($2) ORDER BY advisory_id",
    )
    .bind(workspace)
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

/// Those of these repositories of the workspace whose claims were not asked
/// about with everything as it is now, and those whose packages are still to be
/// compared with the feed that came last.
async fn overdue(
    c: &mut sqlx::PgConnection,
    workspace: &str,
    assets: &[String],
) -> Result<[HashSet<String>; 2], sqlx::Error> {
    let of = format!("{OF_THESE} AND r.workspace_id = $2::uuid");
    let rows = sqlx::query(sqlx::AssertSqlSafe(facts(&of)))
        .bind(assets)
        .bind(workspace)
        .fetch_all(&mut *c)
        .await?;
    let those = |column: &str, so: bool| {
        rows.iter()
            .filter_map(|row| match row.try_get::<bool, _>(column) {
                Ok(is) if is == so => Some(row.try_get("asset_id")),
                Ok(_) => None,
                Err(error) => Some(Err(error)),
            })
            .collect::<Result<_, _>>()
    };
    Ok([those("asked", false)?, those("uncompared", true)?])
}

/// Whether something that was claimed of a repository of this workspace is still
/// to be asked about with everything as it is now, the feed among it.
pub(crate) async fn waits(
    c: &mut sqlx::PgConnection,
    workspace: &str,
) -> Result<bool, sqlx::Error> {
    let assets = "SELECT asset_id::text FROM nv_asset_repositories WHERE workspace_id = $1::uuid";
    let assets = sqlx::query_scalar(assets).bind(workspace);
    let assets: Vec<String> = assets.fetch_all(&mut *c).await?;
    let [overdue, _] = overdue(c, workspace, &assets).await?;
    Ok(!overdue.is_empty())
}

/// A claim that stood when it was last asked about, which was before something changed.
fn unasked(mut claim: ClaimView) -> ClaimView {
    if claim.state.as_deref() == Some(State::Current.code()) {
        claim.state = None;
        claim.since = None;
    }
    claim
}

/// The claim of a check that is asked about, of which it is still written that
/// another took its place: whose signatures count changed since, and nobody
/// has asked about it yet.
fn anew(claim: &mut ClaimView) {
    if claim.state.as_deref() == Some("replaced") {
        (claim.state, claim.since, claim.replaced_by) = (None, None, None);
        claim.because = json!([]);
    }
}

/// The same of every claim of the dependencies while the newest is withheld:
/// whatever was written of them, and why, is of before.
fn withheld(mut claim: ClaimView) -> ClaimView {
    if claim.key == DEPENDENCIES && claim.replaced_by.is_none() {
        (claim.state, claim.since) = (None, None);
        claim.because = json!([]);
    }
    claim
}

/// The claims of a repository as they may be told: whether they were `asked`
/// about as everything is now, and whether its dependencies are withheld.
fn as_known(claims: Vec<ClaimView>, asked: bool, waits: bool) -> Vec<ClaimView> {
    let told = |claim: ClaimView| {
        let claim = if waits { withheld(claim) } else { claim };
        if asked { claim } else { unasked(claim) }
    };
    claims.into_iter().map(told).collect()
}

/// Whether this is a pass of the dependencies that is told to stand. While the
/// feed that came last is still to be compared, that is one of an inventory
/// with nothing in it, which needs none.
fn needs_none(claim: &ClaimView) -> bool {
    claim.key == DEPENDENCIES
        && claim.state.as_deref() == Some(State::Current.code())
        && claim.outcome == Came::Pass.code()
}

/// The first `most` of `rows`, and whether there were more.
fn first<T>(mut rows: Vec<T>, most: i64) -> (Vec<T>, bool) {
    let most = usize::try_from(most).unwrap_or(usize::MAX);
    let more = rows.len() > most;
    rows.truncate(most);
    (rows, more)
}

/// The claims that stand in the place of others, of the first of these
/// repositories and as many after it as one answer has room for; and how many
/// repositories that is.
async fn newest(
    c: &mut sqlx::PgConnection,
    who: [&str; 2],
    assets: &[String],
) -> Result<(HashMap<String, Vec<ClaimView>>, usize), sqlx::Error> {
    let (mut claimed, mut told, mut of) = (HashMap::new(), 0_usize, 0_usize);
    for some in assets.chunks(READ_AT_ONCE) {
        if told >= MOST_TOLD {
            break;
        }
        let mut read = claims(c, who, some, false).await?;
        read.values_mut().flatten().for_each(anew);
        told = read.values().map(size).fold(told, usize::saturating_add);
        of = of.saturating_add(some.len());
        claimed.extend(read);
    }
    Ok((claimed, of))
}

/// What may be relied on: of every repository its newest claims alone, so that
/// what one answer costs does not grow with all that was ever recorded; of the
/// one `asset` names also those they took the place of, what each rests on and
/// became, and what its builds are made of.
pub(crate) async fn read(
    c: &mut sqlx::PgConnection,
    who: [&str; 2],
    asset: Option<&str>,
) -> Result<Result<Assurance, Refused>, sqlx::Error> {
    told(c, who, asset, asset.is_some()).await
}

/// Whether the repository `r` is in the figures of its workspace: selected, and
/// still listed by its installation, as `posture.rs` counts it. One that was
/// given up keeps its earlier results, and they are in no figure.
const COUNTED: &str = "(r.presence = 'listed' AND COALESCE(r.asset_id IN (SELECT g.asset_id FROM nv_asset_grants g
                         WHERE g.workspace_id = $1::uuid AND ($2::uuid IS NULL OR g.asset_id = $2::uuid) AND g.state = 'verified'), false))";

/// The same of the newest claims alone, for whoever counts them. Of one
/// repository too: a claim is marked as replaced when it is next asked about,
/// and until then the older ones would be counted beside those that took
/// their place.
pub(crate) async fn newest_of(
    c: &mut sqlx::PgConnection,
    who: [&str; 2],
    asset: Option<&str>,
) -> Result<Result<Assurance, Refused>, sqlx::Error> {
    told(c, who, asset, false).await
}

/// The repositories of which something was checked or said, those in the
/// figures first, and one more than are told of.
async fn checked(
    c: &mut sqlx::PgConnection,
    workspace: &str,
    asset: Option<&str>,
) -> Result<Vec<PgRow>, sqlx::Error> {
    sqlx::query(sqlx::AssertSqlSafe(format!(
        "SELECT r.asset_id::text AS asset_id, r.full_name, to_char(v.reviewed_at AT TIME ZONE 'UTC', {TIME}) AS reviewed_at, {ACCESS} AS access,
                COALESCE(v.withheld, false) AS withheld, {COUNTED} AS counted,
                EXISTS (SELECT 1 FROM nv_assurance_records p WHERE p.asset_id = r.asset_id) AS recorded
           FROM nv_asset_repositories r LEFT JOIN nv_assurance_reviews v ON v.asset_id = r.asset_id
          WHERE r.workspace_id = $1::uuid AND r.asset_id = COALESCE($2::uuid, r.asset_id)
            AND ($2 IS NOT NULL OR EXISTS (SELECT 1 FROM nv_assurance_claims o WHERE o.asset_id = r.asset_id)
                 OR EXISTS (SELECT 1 FROM nv_assurance_records p WHERE p.asset_id = r.asset_id)
                 OR EXISTS (SELECT 1 FROM nv_code_scans s WHERE s.workspace_id = r.workspace_id AND s.asset_id = r.asset_id AND s.state = 'succeeded'))
          ORDER BY counted DESC, access DESC, r.full_name, r.asset_id LIMIT $3"
    )))
    .bind(workspace)
    .bind(asset)
    .bind(MOST_ASSETS.saturating_add(1))
    .fetch_all(c)
    .await
}

async fn told(
    c: &mut sqlx::PgConnection,
    [workspace, principal]: [&str; 2],
    asset: Option<&str>,
    whole: bool,
) -> Result<Result<Assurance, Refused>, sqlx::Error> {
    let rows = checked(c, workspace, asset).await?;
    if asset.is_some() && rows.is_empty() {
        return Ok(Err(Refused::Unknown));
    }
    let counted = rows
        .iter()
        .map(|row| row.try_get("counted"))
        .collect::<Result<Vec<bool>, _>>()?;
    let (rows, more) = first(rows, MOST_ASSETS);
    let mut assets: Vec<String> = rows
        .iter()
        .map(|row| row.try_get("asset_id"))
        .collect::<Result<_, _>>()?;

    let who = [workspace, principal];
    let (mut claimed, of) = if whole {
        (claims(c, who, &assets, true).await?, assets.len())
    } else {
        newest(c, who, &assets).await?
    };
    let truncated = more || of < assets.len();
    let counted_truncated = counted.get(of).copied().unwrap_or(false);
    assets.truncate(of);
    let mut seen = Vec::new();
    if let Some(asset) = asset.filter(|_| whole) {
        let ids: Vec<&str> = claimed
            .values()
            .flatten()
            .map(|one| one.claim_id.as_str())
            .collect();
        let (mut rested, mut became) = (rests(c, &ids).await?, changes(c, &ids).await?);
        for one in claimed.values_mut().flatten() {
            one.rests_on = rested.remove(&one.claim_id).unwrap_or_default();
            one.changes = became.remove(&one.claim_id).unwrap_or_default();
        }
        seen = parts(c, [workspace, asset]).await?;
    }
    let past = usize::try_from(MOST_PARTS).unwrap_or(usize::MAX);
    let cut = seen
        .get(past)
        .map(|one| (one.kind.clone(), one.part.clone()));
    let (mut parts, parts_truncated) = first(seen, MOST_PARTS);
    // A part is told with all of its layers, or not at all: a layer left out would read as one that no record states.
    parts.retain(|one| {
        cut.as_ref()
            .is_none_or(|(kind, part)| one.kind != *kind || one.part != *part)
    });
    let mut ids: HashSet<String> = HashSet::new();
    for one in claimed.values().flatten() {
        ids.extend(advisories_in(&one.because).map(str::to_owned));
        for change in &one.changes {
            ids.extend(advisories_in(&change.because).map(str::to_owned));
        }
    }
    let advisories = named(c, workspace, ids).await?;
    let [overdue, uncompared] = overdue(c, workspace, &assets).await?;

    let assets = rows
        .iter()
        .take(of)
        .map(|row| {
            let asset_id: String = row.try_get("asset_id")?;
            let asked = !overdue.contains(&asset_id);
            let (claims, truncated) =
                first(claimed.remove(&asset_id).unwrap_or_default(), MOST_CLAIMS);
            let claims = as_known(claims, asked, row.try_get("withheld")?);
            Ok(Assured {
                full_name: row.try_get("full_name")?,
                access: row.try_get("access")?,
                counted: row.try_get("counted")?,
                asked,
                reviewed_at: row.try_get("reviewed_at")?,
                uncompared: uncompared.contains(&asset_id) && !claims.iter().any(needs_none),
                claims,
                recorded: row.try_get("recorded")?,
                parts: parts.clone(),
                truncated,
                parts_truncated,
                asset_id,
            })
        })
        .collect::<Result<_, sqlx::Error>>()?;
    Ok(Ok(Assurance {
        feed: feed_now(c, workspace, asset).await?,
        assets,
        advisories,
        truncated,
        counted_truncated,
    }))
}
