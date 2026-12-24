//! What was claimed of a repository, on what evidence, and whether it still
//! stands (NX-7, ADR-127, migration 058).
//!
//! Evidence comes from two places: a scan of this service, which makes two
//! claims of its commit as soon as it has succeeded, and a record its owner
//! hands in ([`Record`]). Neither is ever changed. Whether a claim stands is
//! decided from the facts of one moment (`nv_authority::assurance`): the
//! advisories the feed holds, the newest version seen of each part it rests
//! on, the branch, the rules in force, a policy taken back, its age, and the
//! access to the repository. It is asked again when one of those is another
//! than it was, and never otherwise; asking twice changes nothing. What
//! changed is added to the claim's own history, with every reason. Until it
//! was asked again, however long that takes, nobody is told that it stands.
//!
//! The order in which things came does not matter: the newest claim of a key
//! is the one that is asked about, by when it was observed, and one that
//! arrives late takes the place of none that is newer. Of two observed at one
//! moment the one that failed is asked about.

use std::collections::{HashMap, HashSet};

use nv_authority::assurance::{
    Because, Claim, Need, Now, Outcome as Came, Source, State, Why, differs, stand,
};
use nv_manifests::advisory::{self, Answer};
use nv_manifests::name_key;
use serde::Serialize;
use serde_json::{Map, Value, json};
use sqlx::Row;
use sqlx::postgres::PgRow;

use crate::StoreError;
use crate::advisories::{
    JUDGED_AT_ONCE, LISTED, LOOKED_MINUTES, OLD_DAYS, Standing, by_package, naming,
};
use crate::assets::{AssetStore, Outcome, Refused, Scope, audit};
pub use crate::assurance_record::{LONGEST, Record};
use crate::assurance_view::read;
use crate::findings::{fit, size};

/// How long what a scan claims is fresh.
const FRESH_DAYS: i64 = 30;
/// The most records one repository ever keeps: none is taken away for another.
pub const RECORDS_PER_ASSET: i64 = 500;
/// The most different checks that its records may claim, so that asking about
/// all of them again fits the time one transaction has.
pub const CHECKS_PER_ASSET: i64 = 200;
/// How far ahead of the clock a record may say that it was observed.
const AHEAD_MINUTES: i64 = 5;
/// The most reasons that are kept of one claim, the gravest.
const MOST_REASONS: usize = 40;
/// The most matches of a scan's packages with an advisory that are asked about.
const MOST_MATCHES: i64 = 50;
/// The engine whose rules this deployment pins.
const OWN_ENGINE: &str = "uranus";
/// The order of the claims `o` of one key, each with the record `p` it is from:
/// the newest observed first, and of one moment the one that says the worst,
/// whichever came first.
const NEWEST: &str = "o.observed_at DESC, CASE o.outcome WHEN 'fail' THEN 0 WHEN 'unknown' THEN 1 ELSE 2 END, COALESCE(p.digest, o.scan_id::text)";

/// What a scan claims: that nothing grave is in the code, and that no advisory
/// names what it uses.
const CODE: &str = "scan.code";
const DEPENDENCIES: &str = "scan.dependencies";

/// What became of a record that was handed in.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Taken {
    pub record_id: String,
    /// Whether it had been taken before: the same document is one record.
    pub again: bool,
}

/// What a review changed: how many results that stood do no more, and how many
/// checks stand again as passed that did not stand.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Reviewed {
    pub recalled: usize,
    pub restored: usize,
}

/// One part of a build, at the version it was seen at.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Part {
    pub layer: String,
    pub kind: String,
    pub name: String,
    /// None: nobody observed it, and `found_in` says why.
    pub version: Option<String>,
    pub found_in: String,
    /// Whether an advisory of its kind would be heard of here.
    pub watched: bool,
    /// When the record that says so was observed.
    pub observed_at: String,
}

/// What a claim's evidence is: a scan of this service, or a record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Evidence {
    pub scan_id: Option<String>,
    pub record: Option<RecordView>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RecordView {
    pub record_id: String,
    pub name: String,
    pub digest: String,
    pub artifact: Option<String>,
    pub policy_id: String,
    pub policy_version: i32,
    pub submitted_at: String,
    /// Whether the reader handed it in.
    pub by_you: bool,
}

/// One change of whether a claim stands.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Change {
    pub seq: i32,
    pub at: String,
    pub state: String,
    pub because: Value,
    pub replaced_by: Option<String>,
}

/// A claim, as it was made and as it stands.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ClaimView {
    pub claim_id: String,
    pub key: String,
    pub title: String,
    pub scope: String,
    /// What it came to: `pass`, `fail` or `unknown`. It never changes.
    pub outcome: String,
    pub revision: String,
    pub engine: String,
    pub engine_version: Option<String>,
    pub engine_digest: Option<String>,
    pub observed_at: String,
    pub fresh_until: String,
    pub evidence: Evidence,
    pub rests_on: Vec<Part>,
    /// `current`, `stale`, `requalifying`, `unknown` or `replaced`; none before it was first asked about, and
    /// while what it stood on is another than when it was last asked about.
    pub state: Option<String>,
    pub since: Option<String>,
    /// Every reason, the gravest first.
    pub because: Value,
    pub replaced_by: Option<String>,
    /// The latest first; none where only the claims that stand were asked for.
    pub changes: Vec<Change>,
}

/// A repository and what was claimed of it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
#[allow(clippy::struct_excessive_bools)] // each is a fact of its own, as the page says it
pub struct Assured {
    pub asset_id: String,
    pub full_name: String,
    /// Whether the workspace may still read it.
    pub access: bool,
    /// Whether its claims were asked about with everything as it is now. Where
    /// they were not, none is said to stand: its state is none until it is
    /// asked about again.
    pub asked: bool,
    pub reviewed_at: Option<String>,
    pub claims: Vec<ClaimView>,
    /// The newest version seen of each part, whichever record saw it, and the parts nobody saw.
    pub parts: Vec<Part>,
    /// Whether more was claimed of it than is told here, and whether it has more parts.
    pub truncated: bool,
    pub parts_truncated: bool,
}

/// What an advisory that a reason names says of itself, as the feed has it now.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Named {
    pub id: String,
    pub aliases: Vec<String>,
    pub severity: Option<String>,
    pub summary: String,
    pub withdrawn: bool,
}

/// What a workspace may rely on, and what not.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Assurance {
    pub feed: Option<Standing>,
    pub assets: Vec<Assured>,
    /// The advisories the reasons name.
    pub advisories: Vec<Named>,
    /// Whether there are more repositories than are told of here.
    pub truncated: bool,
}

impl Assurance {
    /// The answer cut to about `limit` bytes: whole repositories, the first
    /// ones, and whether there are more. The first is there however large it
    /// is, with as many of its claims as fit.
    #[must_use]
    pub fn within(mut self, limit: usize) -> Self {
        let mut assets = std::mem::take(&mut self.assets);
        let room = limit.saturating_sub(size(&self));
        if let Some(first) = assets.first_mut() {
            let mut claims = std::mem::take(&mut first.claims);
            // What is around them, and the marks of the list that it stands in.
            let around = size(first).saturating_add(8);
            first.truncated |= fit(&mut claims, room.saturating_sub(around));
            first.claims = claims;
        }
        self.truncated |= fit(&mut assets, room);
        Self { assets, ..self }
    }
}

/// Every fact outside the claims of a repository that can change what is said
/// of them, as columns and as one text, for the repositories `$1` names or, with
/// none, for all; and whether its claims were asked about with these facts, and
/// none has aged since.
pub(crate) fn facts() -> String {
    format!(
        "SELECT r.asset_id::text AS asset_id, r.workspace_id::text AS workspace_id, held.access, now.head, latest.scan_id::text AS scan_id, live.scan_id IS NOT NULL AS checking,
                e.engine_version, e.ruleset_digest, f.old, f.unread, f.problem, f.seq IS NOT NULL AS fed, judged.behind, (extract(epoch FROM clock_timestamp()) * 1000000)::int8 AS at,
                v.asset_id IS NOT NULL AND v.facts = said.facts AND COALESCE(v.aged_at >= clock_timestamp(), true) AS asked, v.reviewed_at, said.facts
           FROM nv_asset_repositories r
          CROSS JOIN LATERAL (SELECT EXISTS (SELECT 1 FROM nv_asset_grants g WHERE g.asset_id = r.asset_id AND g.state = 'verified' AND g.expires_at > now()) AS access) held
           LEFT JOIN LATERAL (SELECT s.scan_id, s.requested_at, s.commit_sha FROM nv_code_scans s
                               WHERE s.workspace_id = r.workspace_id AND s.asset_id = r.asset_id AND s.state = 'succeeded'
                               ORDER BY s.finished_at DESC, s.scan_id LIMIT 1) latest ON true
           LEFT JOIN LATERAL (SELECT l.scan_id, s.finished_at FROM ({LISTED}) l JOIN nv_code_scans s ON s.scan_id = l.scan_id) listed ON true
           LEFT JOIN LATERAL (SELECT s.scan_id FROM nv_code_scans s WHERE s.asset_id = r.asset_id AND s.state IN ('queued', 'running') LIMIT 1) live ON true
           LEFT JOIN nv_asset_advisory_judgements j ON j.asset_id = r.asset_id
           LEFT JOIN nv_assurance_rules e ON true
          -- A feed whose file cannot be read now says nothing of now. One older than what was taken is no outage: it was refused, and what was taken stands.
           LEFT JOIN LATERAL (SELECT seq, taken_at, COALESCE(as_of < now() - {OLD_DAYS} * interval '1 day', false) AS old, NULLIF(problem, 'feed_older') AS problem,
                                     checked_at < now() - {LOOKED_MINUTES} * interval '1 minute' AS unread FROM nv_advisory_feed WHERE seq > 0) f ON true
          -- The latest inventory is asked about within seconds of the feed that changed. Where it has not been for minutes, nobody
          -- does, and what was said of its dependencies is not known to hold.
          CROSS JOIN LATERAL (SELECT f.seq IS NOT NULL AND listed.scan_id IS NOT NULL AND (j.scan_id, j.seq) IS DISTINCT FROM (listed.scan_id, f.seq)
                                     AND greatest(f.taken_at, listed.finished_at) < now() - {LOOKED_MINUTES} * interval '1 minute' AS behind) judged
          CROSS JOIN LATERAL (SELECT count(*) AS n FROM nv_assurance_records p WHERE p.asset_id = r.asset_id) records
          CROSS JOIN LATERAL (SELECT count(*) AS n FROM nv_assurance_revocations x WHERE x.workspace_id = r.workspace_id) revoked
          -- Where the branch is: as it was seen since the latest scan was asked for, and else where that scan found it.
          CROSS JOIN LATERAL (SELECT CASE WHEN r.head_checked_at > latest.requested_at THEN r.head_sha ELSE latest.commit_sha END AS head) now
          CROSS JOIN LATERAL (SELECT concat_ws(' ', 'access', held.access, 'scan', latest.scan_id, 'live', live.scan_id, 'head', now.head, 'rules', e.engine_version, e.ruleset_digest,
                                               'feed', f.seq, f.old, f.unread, f.problem, 'judged', j.scan_id, j.seq, judged.behind, 'records', records.n, 'revoked', revoked.n) AS facts) said
           LEFT JOIN nv_assurance_reviews v ON v.asset_id = r.asset_id
          WHERE ($1::uuid[] IS NULL OR r.asset_id = ANY($1::uuid[])) AND (latest.scan_id IS NOT NULL OR records.n > 0)"
    )
}

/// A claim that is still asked about, and what was last said of it.
struct Asked {
    id: String,
    key: String,
    came: Came,
    scan: Option<String>,
    /// Whether the scan's inventory is known not to be whole.
    unseen: bool,
    /// Whether it is whole and lists nothing: no advisory could name any of it.
    bare: bool,
    revision: String,
    /// The version of this service's engine and the digest of its rules, where that made it.
    engine: [Option<String>; 2],
    fresh_until: i64,
    policy: Option<String>,
    revoked: bool,
    /// The newest claim of its key, itself where none took its place.
    head: String,
    state: Option<String>,
    because: Value,
    seq: i32,
}

/// One thing a claim rests on, with what names it now.
struct Rests {
    layer: String,
    kind: String,
    name: String,
    version: Option<String>,
    since: Option<String>,
    watched: bool,
    /// The advisories that name that version: each one's id, whether it does for certain, and the version it was fixed in.
    named: Vec<(String, bool, Option<String>)>,
}

/// What is said of a claim now.
struct Said {
    state: &'static str,
    because: Value,
    replaced_by: Option<String>,
}

/// What is so of the feed beside whether it is there and how old it is.
struct Heard {
    /// Whether the latest inventory was not judged by it for minutes.
    behind: bool,
    /// What keeps its file from being read now.
    problem: Option<String>,
}

impl AssetStore {
    /// Says which rules this deployment holds its own scans to: the engine's
    /// version, and the digest of its rules where this plane was given one.
    ///
    /// # Errors
    ///
    /// Any [`StoreError`].
    pub async fn rules_in_force(
        &self,
        engine_version: &str,
        ruleset_digest: Option<&str>,
    ) -> Result<(), StoreError> {
        let owned = (engine_version.to_owned(), ruleset_digest.map(str::to_owned));
        self.transact(Scope::System, move |c| {
            Box::pin(async move {
                let (version, digest) = owned;
                sqlx::query(
                    "INSERT INTO nv_assurance_rules AS r (engine_version, ruleset_digest) VALUES ($1, $2)
                     ON CONFLICT (rules) DO UPDATE
                        SET engine_version = EXCLUDED.engine_version, said_at = EXCLUDED.said_at,
                            ruleset_digest = COALESCE(EXCLUDED.ruleset_digest, CASE WHEN r.engine_version = EXCLUDED.engine_version THEN r.ruleset_digest END)",
                )
                .bind(version)
                .bind(digest)
                .execute(&mut *c)
                .await?;
                Ok(Ok(()))
            })
        })
        .await?
        .map_err(|_| StoreError::Unavailable)
    }

    /// Takes a record the owner of a repository hands in. The same document
    /// again is the same record, and changes nothing.
    ///
    /// # Errors
    ///
    /// [`Refused::Unknown`] for a repository this workspace does not hold,
    /// [`Refused::RecordAhead`] for one observed in the future,
    /// [`Refused::RecordsFull`], [`Refused::ChecksFull`],
    /// [`Refused::NotOwner`], and any [`StoreError`].
    pub async fn take_record(
        &self,
        principal: &str,
        workspace: &str,
        asset_id: &str,
        record: Record,
        correlation: &str,
    ) -> Outcome<Taken> {
        let owned = (
            workspace.to_owned(),
            principal.to_owned(),
            asset_id.to_owned(),
            correlation.to_owned(),
        );
        self.transact(Scope::Owner { principal, workspace }, move |c| {
            Box::pin(async move {
                let (w, p, a, k) = owned;
                hold(c, &a).await?;
                let room = sqlx::query(
                    "SELECT (SELECT record_id::text FROM nv_assurance_records WHERE asset_id = r.asset_id AND digest = $3) AS before,
                            (SELECT count(*) FROM nv_assurance_records WHERE asset_id = r.asset_id) >= $4 AS full,
                            (SELECT count(*) FROM (SELECT key FROM nv_assurance_claims WHERE asset_id = r.asset_id AND record_id IS NOT NULL
                                                    UNION SELECT unnest($7::text[])) claimed) > $8 AS checks,
                            timestamptz 'epoch' + $5::int8 * interval '1 microsecond' > clock_timestamp() + $6 * interval '1 minute' AS ahead
                       FROM nv_asset_repositories r WHERE r.workspace_id = $1::uuid AND r.asset_id = $2::uuid",
                )
                .bind(&w)
                .bind(&a)
                .bind(&record.digest)
                .bind(RECORDS_PER_ASSET)
                .bind(record.observed_at)
                .bind(AHEAD_MINUTES)
                .bind(record.claims.iter().map(|one| one.key.clone()).collect::<Vec<_>>())
                .bind(CHECKS_PER_ASSET)
                .fetch_optional(&mut *c)
                .await?;
                let Some(room) = room else {
                    return Ok(Err(Refused::Unknown));
                };
                if let Some(record_id) = room.try_get("before")? {
                    return Ok(Ok(Taken { record_id, again: true }));
                }
                for (column, refused) in [
                    ("full", Refused::RecordsFull),
                    ("ahead", Refused::RecordAhead),
                    ("checks", Refused::ChecksFull),
                ] {
                    if room.try_get(column)? {
                        return Ok(Err(refused));
                    }
                }
                let record_id = keep(c, [&w, &p, &a], &record).await?;
                audit(c, Some(&w), "assurance", "record", "record_taken", &k, Some(&p), None, Some(&a)).await?;
                Ok(Ok(Taken { record_id, again: false }))
            })
        })
        .await
    }

    /// Takes a policy back, in one version, for the whole workspace. Again, it
    /// is taken back already: false.
    ///
    /// # Errors
    ///
    /// [`Refused::Unknown`] where no record of the workspace was made under
    /// it, [`Refused::NotOwner`], and any [`StoreError`].
    pub async fn revoke_qualification_policy(
        &self,
        principal: &str,
        workspace: &str,
        (policy, version): (&str, i32),
        reason: &str,
        correlation: &str,
    ) -> Outcome<bool> {
        let owned = (
            workspace.to_owned(),
            principal.to_owned(),
            policy.to_owned(),
            reason.to_owned(),
            correlation.to_owned(),
        );
        self.transact(Scope::Owner { principal, workspace }, move |c| {
            Box::pin(async move {
                let (w, p, policy, reason, k) = owned;
                let used: bool = sqlx::query_scalar(
                    "SELECT EXISTS (SELECT 1 FROM nv_assurance_records WHERE workspace_id = $1::uuid AND policy_id = $2 AND policy_version = $3)",
                )
                .bind(&w)
                .bind(&policy)
                .bind(version)
                .fetch_one(&mut *c)
                .await?;
                if !used {
                    return Ok(Err(Refused::Unknown));
                }
                let done = sqlx::query(
                    "INSERT INTO nv_assurance_revocations(workspace_id, policy_id, policy_version, reason, revoked_by)
                     VALUES ($1::uuid, $2, $3, $4, $5::uuid) ON CONFLICT DO NOTHING",
                )
                .bind(&w)
                .bind(&policy)
                .bind(version)
                .bind(&reason)
                .bind(&p)
                .execute(&mut *c)
                .await?
                .rows_affected()
                    > 0;
                if done {
                    audit(c, Some(&w), "assurance", "record", "policy_revoked", &k, Some(&p), None, None).await?;
                }
                Ok(Ok(done))
            })
        })
        .await
    }

    /// The repositories whose claims are to be asked about again, but those of
    /// `aside`: one of each workspace in turn, so that none waits for all of
    /// another's, and of one workspace the one longest without first.
    ///
    /// # Errors
    ///
    /// Any [`StoreError`].
    pub async fn to_review(
        &self,
        aside: Vec<String>,
        limit: i64,
    ) -> Result<Vec<String>, StoreError> {
        self.snapshot(Scope::System, move |c| {
            Box::pin(async move {
                let due = sqlx::query(sqlx::AssertSqlSafe(format!(
                    "SELECT asset_id FROM (
                       SELECT asset_id, reviewed_at, row_number() OVER (PARTITION BY workspace_id ORDER BY reviewed_at NULLS FIRST, asset_id) AS turn
                         FROM ({}) due WHERE NOT asked AND asset_id <> ALL($2::text[])) each
                      ORDER BY turn, reviewed_at NULLS FIRST, asset_id LIMIT $3",
                    facts()
                )))
                .bind(None::<Vec<String>>)
                .bind(aside)
                .bind(limit)
                .fetch_all(&mut *c)
                .await?;
                Ok(Ok(due.iter().map(|row| row.try_get("asset_id")).collect::<Result<_, _>>()?))
            })
        })
        .await?
        .map_err(|_| StoreError::Unavailable)
    }

    /// Asks again about what was claimed of a repository, where any fact is
    /// another than when it was last asked, or a claim has aged since.
    ///
    /// # Errors
    ///
    /// Any [`StoreError`]; nothing of the review is kept then.
    pub async fn review(
        &self,
        asset: &str,
        correlation: &str,
    ) -> Result<Option<Reviewed>, StoreError> {
        let owned = (asset.to_owned(), correlation.to_owned());
        self.transact(Scope::System, move |c| {
            Box::pin(async move {
                let (asset, correlation) = owned;
                Ok(Ok(review_one(c, &asset, &correlation).await?))
            })
        })
        .await?
        .map_err(|_| StoreError::Unavailable)
    }

    /// What the workspace may rely on: of each repository the newest claim of
    /// each key, or, of the one `asset` names, every claim that is kept, with
    /// all that became of it.
    ///
    /// # Errors
    ///
    /// [`Refused::Unknown`] for a repository this workspace does not hold,
    /// [`Refused::NotOwner`], and any [`StoreError`].
    pub async fn assurance(
        &self,
        principal: &str,
        workspace: &str,
        asset: Option<&str>,
    ) -> Outcome<Assurance> {
        let owned = (
            workspace.to_owned(),
            principal.to_owned(),
            asset.map(str::to_owned),
        );
        self.snapshot(
            Scope::Owner {
                principal,
                workspace,
            },
            move |c| {
                Box::pin(async move {
                    let (w, p, a) = owned;
                    read(c, [&w, &p], a.as_deref()).await
                })
            },
        )
        .await
    }
}

/// One review or one new record of a repository at a time.
async fn hold(c: &mut sqlx::PgConnection, asset: &str) -> Result<(), sqlx::Error> {
    sqlx::query("SELECT pg_advisory_xact_lock(hashtext('nv.assurance-review'), hashtext($1))")
        .bind(asset)
        .execute(&mut *c)
        .await?;
    Ok(())
}

/// Keeps a record with its parts, its claims, and what each rests on.
async fn keep(
    c: &mut sqlx::PgConnection,
    [workspace, principal, asset]: [&str; 3],
    record: &Record,
) -> Result<String, sqlx::Error> {
    let id: String = sqlx::query_scalar(
        "INSERT INTO nv_assurance_records(record_id, workspace_id, asset_id, digest, name, revision, artifact, policy_id, policy_version, observed_at, submitted_by, document)
         VALUES (gen_random_uuid(), $1::uuid, $2::uuid, $3, $4, $5, $6, $7, $8, timestamptz 'epoch' + $9::int8 * interval '1 microsecond', $10::uuid, $11) RETURNING record_id::text",
    )
    .bind(workspace)
    .bind(asset)
    .bind(&record.digest)
    .bind(&record.name)
    .bind(&record.revision)
    .bind(&record.artifact)
    .bind(&record.policy.id)
    .bind(record.policy.version)
    .bind(record.observed_at)
    .bind(principal)
    .bind(&record.text)
    .fetch_one(&mut *c)
    .await?;
    // The document's own lists: what is kept in rows is what was read of it.
    sqlx::query(
        "INSERT INTO nv_assurance_components(record_id, workspace_id, asset_id, layer, kind, name, version, found_in)
         SELECT p.record_id, p.workspace_id, p.asset_id, o.layer, o.kind, o.name, o.version, o.\"foundIn\"
           FROM nv_assurance_records p, jsonb_to_recordset(p.document::jsonb -> 'components') AS o(layer text, kind text, name text, version text, \"foundIn\" text)
          WHERE p.record_id = $1::uuid",
    )
    .bind(&id)
    .execute(&mut *c)
    .await?;
    sqlx::query(
        "WITH stated AS (
           SELECT p.*, o.key, o.title, o.scope, o.outcome, o.engine, o.\"freshDays\" AS fresh_days, o.\"restsOn\" AS rests_on
             FROM nv_assurance_records p, jsonb_to_recordset(p.document::jsonb -> 'claims')
                  AS o(key text, title text, scope text, outcome text, engine jsonb, \"freshDays\" integer, \"restsOn\" jsonb)
            WHERE p.record_id = $1::uuid),
         made AS (
           INSERT INTO nv_assurance_claims(claim_id, workspace_id, asset_id, key, title, scope, outcome, record_id, revision, engine, engine_version, engine_digest,
                                           observed_at, fresh_until)
           SELECT gen_random_uuid(), workspace_id, asset_id, key, title, scope, outcome, record_id, revision, engine ->> 'name', engine ->> 'version', engine ->> 'digest',
                  observed_at, observed_at + fresh_days * interval '1 day'
             FROM stated RETURNING claim_id, key)
         INSERT INTO nv_assurance_needs(claim_id, workspace_id, record_id, layer, kind, name)
         SELECT made.claim_id, stated.workspace_id, stated.record_id, n.layer, n.kind, n.name
           FROM stated JOIN made USING (key), jsonb_to_recordset(stated.rests_on) AS n(layer text, kind text, name text)",
    )
    .bind(&id)
    .execute(&mut *c)
    .await?;
    Ok(id)
}

/// What the latest scan claims, once: of its code, and of its dependencies
/// where the feed was asked about its inventory.
async fn claim_scan(c: &mut sqlx::PgConnection, scan: &str) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO nv_assurance_claims(claim_id, workspace_id, asset_id, key, title, scope, outcome, scan_id, revision, engine, engine_version, engine_digest,
                                         observed_at, fresh_until)
         SELECT gen_random_uuid(), s.workspace_id, s.asset_id, said.key, said.title, said.scope, said.outcome, s.scan_id, s.commit_sha, s.engine, s.engine_version, s.ruleset_digest,
                s.finished_at, s.finished_at + $2 * interval '1 day'
           FROM nv_code_scans s
          CROSS JOIN LATERAL (SELECT COALESCE(s.coverage -> 'complete' = 'true'::jsonb AND s.coverage -> 'treeTruncated' = 'false'::jsonb, false) AS whole) read
          CROSS JOIN LATERAL (
            SELECT $3 AS key, 'No critical or serious finding in the code' AS title,
                   CASE WHEN read.whole THEN 'Every file of the commit that the engine reads.' ELSE 'Part of the commit: its scan says what was left out.' END AS scope,
                   CASE WHEN EXISTS (SELECT 1 FROM nv_code_scan_findings n WHERE n.scan_id = s.scan_id AND n.severity IN ('critical', 'serious')) THEN 'fail'
                        WHEN read.whole THEN 'pass' ELSE 'unknown' END AS outcome
            UNION ALL
            SELECT $4, 'No known advisory names a version in its inventory',
                   'The ' || j.components || ' packages of its inventory' || CASE WHEN j.whole THEN '' ELSE ', which is not whole' END || ', by the feed as of '
                     || to_char(j.as_of AT TIME ZONE 'UTC', 'YYYY-MM-DD') || '. A range that names no version to begin from is in no inventory.',
                   CASE WHEN named.certain THEN 'fail' WHEN named.possible OR NOT j.whole THEN 'unknown' ELSE 'pass' END
              FROM nv_asset_advisory_judgements j
             CROSS JOIN LATERAL (SELECT COALESCE(bool_or(o.state = 'affected'), false) AS certain, COALESCE(bool_or(o.state = 'possible'), false) AS possible
                                   FROM nv_asset_advisories o WHERE o.asset_id = j.asset_id AND o.ended_at IS NULL) named
             WHERE j.asset_id = s.asset_id AND j.scan_id = s.scan_id) said
          WHERE s.scan_id = $1::uuid AND s.state = 'succeeded'
         ON CONFLICT (scan_id, key) DO NOTHING",
    )
    .bind(scan)
    .bind(FRESH_DAYS)
    .bind(CODE)
    .bind(DEPENDENCIES)
    .execute(&mut *c)
    .await?;
    Ok(())
}

/// The claims of an asset that none has taken the place of so far, the newest
/// of each key first.
async fn asked(c: &mut sqlx::PgConnection, asset: &str) -> Result<Vec<Asked>, sqlx::Error> {
    sqlx::query(sqlx::AssertSqlSafe(format!(
        "SELECT o.claim_id::text AS id, o.key, o.outcome, o.scan_id::text AS scan_id, o.revision,
                CASE WHEN o.engine = $2 THEN o.engine_version END AS engine_version, CASE WHEN o.engine = $2 THEN o.engine_digest END AS engine_digest,
                (extract(epoch FROM o.fresh_until) * 1000000)::int8 AS fresh_until, p.policy_id || ' ' || p.policy_version AS policy,
                EXISTS (SELECT 1 FROM nv_assurance_revocations x
                         WHERE x.workspace_id = p.workspace_id AND x.policy_id = p.policy_id AND x.policy_version = p.policy_version) AS revoked,
                first_value(o.claim_id) OVER newest ::text AS head, t.state, t.because::text AS because, COALESCE(t.seq, 0) AS seq,
                j.whole IS FALSE AS unseen, COALESCE(j.whole AND j.components = 0, false) AS bare
           FROM nv_assurance_claims o
           LEFT JOIN nv_asset_advisory_judgements j ON j.asset_id = o.asset_id AND j.scan_id = o.scan_id
           LEFT JOIN nv_assurance_records p ON p.record_id = o.record_id
           LEFT JOIN nv_assurance_standings t ON t.claim_id = o.claim_id
          WHERE o.asset_id = $1::uuid AND t.state IS DISTINCT FROM 'replaced'
         WINDOW newest AS (PARTITION BY o.key ORDER BY {NEWEST})
          ORDER BY o.key, {NEWEST}",
    )))
    .bind(asset)
    .bind(OWN_ENGINE)
    .fetch_all(&mut *c)
    .await?
    .iter()
    .map(|row| {
        let (outcome, because): (String, Option<String>) = (row.try_get("outcome")?, row.try_get("because")?);
        Ok(Asked {
            id: row.try_get("id")?,
            key: row.try_get("key")?,
            came: Came::from_code(&outcome).ok_or_else(|| sqlx::Error::Decode("an outcome".into()))?,
            scan: row.try_get("scan_id")?,
            unseen: row.try_get("unseen")?,
            bare: row.try_get("bare")?,
            revision: row.try_get("revision")?,
            engine: [row.try_get("engine_version")?, row.try_get("engine_digest")?],
            fresh_until: row.try_get("fresh_until")?,
            policy: row.try_get("policy")?,
            revoked: row.try_get("revoked")?,
            head: row.try_get("head")?,
            state: row.try_get("state")?,
            because: because.and_then(|text| serde_json::from_str(&text).ok()).unwrap_or_else(|| json!([])),
            seq: row.try_get("seq")?,
        })
    })
    .collect()
}

/// The version a part has since, of those it was seen at when it was seen last:
/// another than the claim's where there is one, and else the claim's own.
fn since(kind: &str, version: Option<&str>, last: Vec<String>) -> Option<String> {
    // Of a package, with or without the `v` that some write before it, as an advisory reads it.
    let spelt = |version: &str| {
        let bare = version.strip_prefix('v').filter(|_| advisory::covers(kind));
        bare.unwrap_or(version).to_owned()
    };
    let Some(version) = version else {
        return last.into_iter().next();
    };
    let own = spelt(version);
    let other = last.into_iter().find(|seen| spelt(seen) != own);
    Some(other.unwrap_or_else(|| version.to_owned()))
}

/// What the claims of records rest on, by claim, and what names each now.
async fn needs(
    c: &mut sqlx::PgConnection,
    asset: &str,
    claims: &[&str],
) -> Result<HashMap<String, Vec<Rests>>, sqlx::Error> {
    // Each part is looked up once, however many claims rest on it.
    let rows = sqlx::query(
        "WITH n AS MATERIALIZED (
           SELECT n.claim_id, n.layer, n.kind, n.name, o.part, o.version FROM nv_assurance_needs n JOIN nv_assurance_components o USING (record_id, layer, kind, name)
            WHERE n.claim_id = ANY($2::uuid[]))
         SELECT n.claim_id::text AS claim_id, n.layer, n.kind, n.name, n.version, COALESCE(seen.last, '{}') AS last
           FROM n JOIN (SELECT part.*, newest.last FROM (SELECT DISTINCT layer, kind, part FROM n) part
                         CROSS JOIN LATERAL (
                           SELECT array_agg(DISTINCT v.version ORDER BY v.version) AS last
                             FROM (SELECT o.version, rank() OVER (ORDER BY p.observed_at DESC) AS place FROM nv_assurance_components o JOIN nv_assurance_records p USING (record_id)
                                    WHERE o.asset_id = $1::uuid AND o.layer = part.layer AND o.kind = part.kind AND o.part = part.part AND o.version IS NOT NULL) v
                            WHERE v.place = 1) newest) seen USING (layer, kind, part)
          ORDER BY n.claim_id, n.layer, n.kind, n.name",
    )
    .bind(asset)
    .bind(claims)
    .fetch_all(&mut *c)
    .await?;
    let mut rests: Vec<(String, Rests)> = rows
        .iter()
        .map(|row| {
            let kind: String = row.try_get("kind")?;
            let version: Option<String> = row.try_get("version")?;
            Ok((
                row.try_get("claim_id")?,
                Rests {
                    layer: row.try_get("layer")?,
                    watched: advisory::covers(&kind),
                    name: row.try_get("name")?,
                    since: since(&kind, version.as_deref(), row.try_get("last")?),
                    kind,
                    version,
                    named: Vec::new(),
                },
            ))
        })
        .collect::<Result<_, sqlx::Error>>()?;
    let watched = |one: &&(String, Rests)| one.1.watched && one.1.version.is_some();
    let keys: HashSet<(String, String)> = rests
        .iter()
        .filter(watched)
        .map(|(_, one)| (one.kind.clone(), name_key(&one.kind, &one.name)))
        .collect();
    let packages = keys
        .iter()
        .map(|(kind, name)| (kind.as_str(), name.as_str()))
        .collect();
    let known = naming(c, packages).await?;
    let by_package = by_package(&known);
    for (n, (_, one)) in rests.iter_mut().enumerate() {
        if n % JUDGED_AT_ONCE == 0 {
            tokio::task::yield_now().await;
        }
        let Some(version) = one.version.as_deref().filter(|_| one.watched) else {
            continue;
        };
        let key = name_key(&one.kind, &one.name);
        let naming = by_package.get(&(one.kind.as_str(), key.as_str()));
        let stated = advisory::Stated::read(&one.kind, &one.name, version, true);
        one.named = naming
            .into_iter()
            .flatten()
            .filter_map(|(advisory, _)| match advisory.judge(&stated) {
                Answer::NotAffected => None,
                Answer::Affected { fixed } => Some((advisory.id.clone(), true, fixed)),
                Answer::MayBe(_) => Some((advisory.id.clone(), false, None)),
            })
            .collect();
    }
    let mut by_claim: HashMap<String, Vec<Rests>> = HashMap::new();
    for (claim, one) in rests {
        by_claim.entry(claim).or_default().push(one);
    }
    Ok(by_claim)
}

/// What the feed names of the asset's own inventory now, as its last judgement
/// has it (057): what the claim of its dependencies rests on.
async fn matches(c: &mut sqlx::PgConnection, asset: &str) -> Result<Vec<Rests>, sqlx::Error> {
    sqlx::query(
        "SELECT ecosystem, name, version, source, advisory_id, state = 'affected' AS certain, fixed FROM nv_asset_advisories
          WHERE asset_id = $1::uuid AND ended_at IS NULL ORDER BY state, advisory_id, ecosystem, name, version LIMIT $2",
    )
    .bind(asset)
    .bind(MOST_MATCHES)
    .fetch_all(&mut *c)
    .await?
    .iter()
    .map(|row| {
        let source: String = row.try_get("source")?;
        Ok(Rests {
            layer: if source == "lock" { "installed" } else { "declared" }.to_owned(),
            kind: row.try_get("ecosystem")?,
            name: row.try_get("name")?,
            version: row.try_get("version")?,
            since: None,
            watched: true,
            named: vec![(row.try_get("advisory_id")?, row.try_get("certain")?, row.try_get("fixed")?)],
        })
    })
    .collect()
}

/// A reason as it is kept: what it is, what it is about, and what was there
/// before and is now. Names and versions alone: what an advisory says of
/// itself is read beside it.
fn told(
    one: Because,
    claim: &Asked,
    rests: &[Rests],
    now: &Now<'_>,
    problem: Option<&str>,
) -> Value {
    let mut told = Map::new();
    let mut put = |key: &str, value: Option<Value>| {
        if let Some(value) = value {
            told.insert(key.to_owned(), value);
        }
    };
    put("why", Some(one.why.code().into()));
    if let Some(about) = one.need.and_then(|place| rests.get(place)) {
        for (key, value) in [
            ("layer", &about.layer),
            ("kind", &about.kind),
            ("name", &about.name),
        ] {
            put(key, Some(value.as_str().into()));
        }
        put("then", about.version.clone().map(Value::from));
        if one.why == Why::ComponentChanged {
            put("now", about.since.clone().map(Value::from));
        }
        if let Some((advisory, _, fixed)) = one.named.and_then(|nth| about.named.get(nth)) {
            put("advisory", Some(advisory.as_str().into()));
            put("fixed", fixed.clone().map(Value::from));
        }
    }
    match one.why {
        Why::RevisionMoved => {
            put("then", Some(claim.revision.as_str().into()));
            put("now", now.head.map(Value::from));
        }
        Why::EngineChanged => {
            // The version where that is another, and else the digest of its rules.
            let was = claim.engine.each_ref().map(Option::as_deref);
            let (then, now) = was
                .into_iter()
                .zip(now.engine)
                .find(|(then, now)| differs(*then, *now))
                .unwrap_or_default();
            put("then", then.map(Value::from));
            put("now", now.map(Value::from));
        }
        Why::PolicyRevoked => put("then", claim.policy.clone().map(Value::from)),
        Why::SourceUnread => put("problem", problem.map(Value::from)),
        _ => {}
    }
    Value::Object(told)
}

/// What may be said of the newest claim of a key.
fn say(claim: &Asked, rests: &[Rests], now: &Now<'_>, heard: &Heard) -> Said {
    let certain: Vec<Vec<bool>> = rests
        .iter()
        .map(|one| one.named.iter().map(|(_, certain, _)| *certain).collect())
        .collect();
    let read: Vec<Need<'_>> = rests
        .iter()
        .zip(&certain)
        .map(|(one, named)| Need {
            version: one.version.as_deref(),
            since: one.since.as_deref(),
            watched: one.watched,
            named,
        })
        .collect();
    let of_scan = claim.scan.is_some();
    let made = Claim {
        outcome: claim.came,
        of_advisories: claim.key == DEPENDENCIES,
        unseen: claim.unseen,
        needs: &read,
        engine: claim.engine.each_ref().map(Option::as_deref),
        revision: of_scan.then_some(claim.revision.as_str()),
        fresh_until: claim.fresh_until,
    };
    let source = match now.source {
        // Of nothing at all no feed would say anything.
        _ if made.of_advisories && claim.bare => Source::Current,
        Source::Current if made.of_advisories && heard.behind => Source::Unread,
        source => source,
    };
    let now = Now {
        revoked: claim.revoked,
        checking: now.checking && of_scan,
        source,
        ..now.clone()
    };
    let (state, because) = stand(&made, &now);
    let because: Vec<Value> = because
        .into_iter()
        .take(MOST_REASONS)
        .map(|one| told(one, claim, rests, &now, heard.problem.as_deref()))
        .collect();
    Said {
        state: state.code(),
        because: because.into(),
        replaced_by: None,
    }
}

async fn review_one(
    c: &mut sqlx::PgConnection,
    asset: &str,
    correlation: &str,
) -> Result<Option<Reviewed>, sqlx::Error> {
    hold(c, asset).await?;
    // The facts first: what commits while this goes on makes the next review due.
    let row = sqlx::query(sqlx::AssertSqlSafe(facts()))
        .bind([asset])
        .fetch_optional(&mut *c)
        .await?;
    let Some(row) = row else {
        return Ok(None);
    };
    if row.try_get("asked")? {
        return Ok(None);
    }
    let workspace: String = row.try_get("workspace_id")?;
    if let Some(scan) = row.try_get::<Option<String>, _>("scan_id")? {
        claim_scan(c, &scan).await?;
    }
    let (fed, old, unread): (bool, Option<bool>, Option<bool>) = (
        row.try_get("fed")?,
        row.try_get("old")?,
        row.try_get("unread")?,
    );
    let tip: Option<String> = row.try_get("head")?;
    let at: i64 = row.try_get("at")?;
    let rules: [Option<String>; 2] = [
        row.try_get("engine_version")?,
        row.try_get("ruleset_digest")?,
    ];
    let heard = Heard {
        behind: row.try_get::<Option<bool>, _>("behind")? == Some(true),
        problem: row.try_get("problem")?,
    };
    let unread = heard.problem.is_some() || unread == Some(true);
    let now = Now {
        at,
        access: row.try_get("access")?,
        engine: rules.each_ref().map(Option::as_deref),
        head: tip.as_deref(),
        revoked: false,
        source: match (fed, unread, old) {
            (false, _, _) => Source::Missing,
            (true, true, _) => Source::Unread,
            (true, _, Some(true)) => Source::Old,
            (true, _, _) => Source::Current,
        },
        checking: row.try_get("checking")?,
    };

    let claims = asked(c, asset).await?;
    let heads: Vec<&Asked> = claims.iter().filter(|one| one.head == one.id).collect();
    let of_records: Vec<&str> = heads
        .iter()
        .filter(|one| one.scan.is_none())
        .map(|one| one.id.as_str())
        .collect();
    let mut rests = needs(c, asset, &of_records).await?;
    if let Some(one) = heads.iter().find(|one| one.key == DEPENDENCIES) {
        rests.insert(one.id.clone(), matches(c, asset).await?);
    }

    let decided = decide(&claims, &rests, &now, &heard);
    write(c, [asset, &workspace], decided.changed).await?;
    if decided.asks_again {
        look_again(c, asset).await?;
    }
    let reviewed = decided.reviewed;
    finish(c, [asset, &workspace, correlation], &row, reviewed).await?;
    Ok(Some(reviewed))
}

/// What asking about every claim of a repository came to.
struct Decided {
    /// The claims of which something else is said now, as they are written.
    changed: Vec<Value>,
    reviewed: Reviewed,
    /// Whether a scan's claim fell by rules that are no longer in force.
    asks_again: bool,
}

/// Decides about every claim from what each rests on and what is so now.
fn decide(
    claims: &[Asked],
    rests: &HashMap<String, Vec<Rests>>,
    now: &Now<'_>,
    heard: &Heard,
) -> Decided {
    // How each check last stood, and stands now: a claim that takes the place of another speaks for it.
    let (mut before, mut after) = (HashMap::new(), HashMap::new());
    let (mut changed, mut asks_again) = (Vec::new(), false);
    for claim in claims {
        let said = if claim.head == claim.id {
            let on = rests.get(&claim.id).map_or(&[][..], Vec::as_slice);
            let said = say(claim, on, now, heard);
            let stands = said.state == State::Current.code();
            after.insert(claim.key.as_str(), (stands, claim.came));
            said
        } else {
            Said {
                state: "replaced",
                because: claim.because.clone(),
                replaced_by: Some(claim.head.clone()),
            }
        };
        if let Some(state) = claim.state.as_deref() {
            before.insert(claim.key.as_str(), state == State::Current.code());
        }
        if claim.state.as_deref() == Some(said.state) && claim.because == said.because {
            continue;
        }
        let other_rules = said.because.as_array().is_some_and(|because| {
            because.iter().any(|one| {
                one.get("why").and_then(Value::as_str) == Some(Why::EngineChanged.code())
            })
        });
        asks_again |= claim.scan.is_some() && other_rules && said.state == State::Stale.code();
        changed.push(json!({
            "id": claim.id, "seq": claim.seq.saturating_add(1), "state": said.state, "because": said.because, "by": said.replaced_by,
        }));
    }
    let count = |stood: bool, as_now: &dyn Fn(bool, Came) -> bool| {
        let one = |(key, (stands, came)): &(&&str, &(bool, Came))| {
            before.get(**key) == Some(&stood) && as_now(*stands, *came)
        };
        after.iter().filter(one).count()
    };
    let reviewed = Reviewed {
        recalled: count(true, &|stands, _| !stands),
        // One that was checked again and failed does not hold again.
        restored: count(false, &|stands, came| stands && came == Came::Pass),
    };
    Decided {
        changed,
        reviewed,
        asks_again,
    }
}

/// Adds each change to its claim's history, and has it be the claim's standing.
async fn write(
    c: &mut sqlx::PgConnection,
    [asset, workspace]: [&str; 2],
    changed: Vec<Value>,
) -> Result<(), sqlx::Error> {
    if changed.is_empty() {
        return Ok(());
    }
    sqlx::query(
        "WITH said AS (SELECT * FROM jsonb_to_recordset($1::jsonb) AS s(id uuid, seq integer, state text, because jsonb, by uuid)),
         added AS (
           INSERT INTO nv_assurance_changes(claim_id, seq, workspace_id, asset_id, state, because, replaced_by)
           SELECT id, seq, $2::uuid, $3::uuid, state, because, by FROM said RETURNING claim_id, seq, at)
         INSERT INTO nv_assurance_standings(claim_id, workspace_id, asset_id, state, because, replaced_by, seq, since)
         SELECT said.id, $2::uuid, $3::uuid, said.state, said.because, said.by, said.seq, added.at FROM said JOIN added ON added.claim_id = said.id
         ON CONFLICT (claim_id) DO UPDATE
            SET since = CASE WHEN nv_assurance_standings.state = EXCLUDED.state THEN nv_assurance_standings.since ELSE EXCLUDED.since END,
                state = EXCLUDED.state, because = EXCLUDED.because, replaced_by = EXCLUDED.replaced_by, seq = EXCLUDED.seq",
    )
    .bind(Value::from(changed).to_string())
    .bind(workspace)
    .bind(asset)
    .execute(&mut *c)
    .await?;
    Ok(())
}

/// Has the repository looked at now, where its owner approved automatic scans
/// and has them on: its commit was read under other rules than are in force,
/// and is then scanned again, within every bound a look has (ADR-123), the
/// pause after the last one among them.
async fn look_again(c: &mut sqlx::PgConnection, asset: &str) -> Result<(), sqlx::Error> {
    sqlx::query(
        "UPDATE nv_asset_watches SET next_look_at = GREATEST(not_before, LEAST(next_look_at, clock_timestamp()))
          WHERE asset_id = $1::uuid AND ended_at IS NULL AND paused_at IS NULL",
    )
    .bind(asset)
    .execute(&mut *c)
    .await?;
    Ok(())
}

/// Keeps what the claims were asked with, and says in the workspace's activity
/// what that changed.
async fn finish(
    c: &mut sqlx::PgConnection,
    [asset, workspace, correlation]: [&str; 3],
    facts: &PgRow,
    reviewed: Reviewed,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO nv_assurance_reviews(asset_id, workspace_id, facts, aged_at, reviewed_at)
         SELECT $1::uuid, $2::uuid, $3, (SELECT min(o.fresh_until) FROM nv_assurance_claims o JOIN nv_assurance_standings t USING (claim_id)
                                          WHERE o.asset_id = $1::uuid AND t.state <> 'replaced' AND o.fresh_until >= timestamptz 'epoch' + $4::int8 * interval '1 microsecond'),
                clock_timestamp()
         ON CONFLICT (asset_id) DO UPDATE SET facts = EXCLUDED.facts, aged_at = EXCLUDED.aged_at, reviewed_at = EXCLUDED.reviewed_at",
    )
    .bind(asset)
    .bind(workspace)
    .bind(facts.try_get::<String, _>("facts")?)
    .bind(facts.try_get::<i64, _>("at")?)
    .execute(&mut *c)
    .await?;
    if reviewed.recalled == 0 && reviewed.restored == 0 {
        return Ok(());
    }
    let count = |n: usize| i32::try_from(n).unwrap_or(i32::MAX);
    sqlx::query(
        "INSERT INTO nv_asset_audit(audit_id, workspace_id, at, stage, decision, reason, correlation_id, asset_id, claims_recalled, claims_restored)
         VALUES (gen_random_uuid(), $1::uuid, clock_timestamp(), 'assurance', 'record', 'claims_changed', $2, $3::uuid, $4, $5)",
    )
    .bind(workspace)
    .bind(correlation)
    .bind(asset)
    .bind(count(reviewed.recalled))
    .bind(count(reviewed.restored))
    .execute(&mut *c)
    .await?;
    Ok(())
}
