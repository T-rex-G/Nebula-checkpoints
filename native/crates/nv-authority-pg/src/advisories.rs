//! What is known of a dependency, judged again when it changes (NX-7, ADR-125).
//!
//! The plane hands in what its operator's file states ([`Feed`]); this keeps
//! it, and judges against it the inventory that each selected repository's
//! latest scan published. The code is not read again and nobody is asked
//! anything: both sides of the judgement are already here.
//!
//! A judgement is made once for each state of the feed and each inventory. It
//! compares what it finds with what stands, ends what no longer does, saying
//! why, and begins what is new, so making it twice changes nothing. What an
//! inventory that is not whole leaves out is not taken for gone.

use std::collections::{HashMap, HashSet};

use nv_manifests::advisory::{Advisory, Answer};
use nv_manifests::name_key;
use serde::Serialize;
use serde_json::{Value, json};
use sqlx::Row;
use sqlx::postgres::PgRow;

use crate::StoreError;
use crate::assets::{AssetStore, Scope};
use crate::scans::digest;

/// The most that is kept of what names one repository's dependencies, the
/// gravest first; the rest is counted.
pub const MAX_KEPT: usize = 2000;
/// The most that is told of what no longer stands, the latest first.
const MAX_ENDED: i64 = 100;
/// How long after its own date a feed is said to be old.
const OLD_DAYS: i64 = 7;
/// How long after a look at its file nobody is taken to look at it any more; a
/// plane that has one looks four times a minute.
const LOOKED_MINUTES: i64 = 5;
/// How far ahead of the clock a feed may be dated. One dated further would
/// keep every later one out.
const AHEAD_MINUTES: i64 = 5;
/// The most advisories that are kept, and the most their records take as they
/// are stored: a feed of a workspace's ecosystems, and not a mirror of a database.
const MAX_ADVISORIES: i64 = 20_000;
const MAX_STORED: i64 = 64 << 20;
/// How many records are held in memory at once while they are read, and while
/// they are written, which has several copies of each.
const RECORDS_AT_ONCE: i64 = 100;
const TAKEN_AT_ONCE: usize = 250;
/// The longest an advisory's record may be (057).
pub const LONGEST_RECORD: usize = 256 << 10;

const TIME: &str = "'YYYY-MM-DD\"T\"HH24:MI:SS\"Z\"'";

/// A feed as its file states it, whole: the plane has read every record of it.
#[derive(Debug, Clone)]
pub struct Feed {
    pub name: String,
    pub as_of: String,
    /// The SHA-256 of the file.
    pub digest: String,
    /// Each advisory once, with its record's own text.
    pub advisories: Vec<(Advisory, String)>,
}

/// What came of handing in a feed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Taken {
    /// It is what is kept already.
    Same,
    /// It is not taken, for this reason.
    Refused(&'static str),
    /// It is taken: how many advisories it brought or changed, and how many it
    /// states otherwise than its database did later.
    New { changed: usize, older: i64 },
}

/// One repository judged again.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Judged {
    pub begun: usize,
    pub ended: usize,
}

/// What this deployment knows of advisories, and of one repository by them.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Known {
    pub feed: Option<Standing>,
    pub judged: Option<Judgement>,
    /// What stands, the gravest first.
    pub found: Vec<Found>,
    /// What no longer does, the latest first.
    pub ended: Vec<Found>,
}

/// How many advisories stand of one repository, beside its findings.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct KnownCount {
    pub affected: i64,
    pub possible: i64,
}

/// The feed: what was last taken of it, and how reading it goes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Standing {
    /// None before any was taken.
    pub name: Option<String>,
    pub as_of: Option<String>,
    pub taken_at: Option<String>,
    pub checked_at: String,
    /// Why the file as it is now was not taken.
    pub problem: Option<String>,
    /// Whether what was last taken is dated more than a week ago.
    pub old: bool,
    /// Whether a plane still looks at the file: not where the setting was taken away, or no plane runs that has it.
    pub looked_at: bool,
}

/// What a repository was last judged by.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Judgement {
    pub scan_id: String,
    pub as_of: String,
    pub judged_at: String,
    /// Whether that is its latest inventory and the feed as it is now.
    pub current: bool,
    /// Whether the inventory is all the repository declares, as far as its scan can say.
    pub whole: bool,
    pub components: i32,
    pub found: i32,
    pub kept: i32,
}

/// An advisory that names a version the repository states.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
#[allow(clippy::struct_excessive_bools)] // each is a fact of its own, as the page says it
pub struct Found {
    pub judgement_id: String,
    pub advisory_id: String,
    pub aliases: Vec<String>,
    pub severity: Option<String>,
    pub summary: String,
    pub modified: String,
    pub ecosystem: String,
    pub name: String,
    pub version: String,
    /// `lock` (installed), `pin` (required exactly) or `range` (the lowest it accepts).
    pub source: String,
    pub direct: bool,
    pub dev: bool,
    pub path: String,
    /// `affected` or `possible`.
    pub state: String,
    /// Why it is only possible: `declared` or `unread`.
    pub uncertain: Option<String>,
    pub fixed: Option<String>,
    pub since: String,
    /// What changed when it was first judged so: `inventory` (a scan brought another) or `advisory` (the code did not).
    pub brought: String,
    /// Whether the inventory last judged states it. One that is not whole may leave out what is still there.
    pub stated: bool,
    /// Whether a finding of the latest scan names it, by this id or another it goes by.
    pub in_findings: bool,
    pub ended_at: Option<String>,
    /// `withdrawn`, `corrected` or `not_declared`.
    pub ended_reason: Option<String>,
}

/// One version a repository states, as its inventory has it.
struct Stated {
    ecosystem: String,
    name: String,
    version: String,
    source: String,
    direct: bool,
    dev: bool,
    path: String,
}

/// An advisory that names one of them.
struct Finding<'a> {
    advisory: &'a Advisory,
    revision: &'a str,
    of: &'a Stated,
    state: &'static str,
    uncertain: Option<&'static str>,
    fixed: Option<String>,
}

/// What a judgement is of, however often it is made: the advisory, and the ecosystem, name and version.
type Key<'a> = (&'a str, &'a str, &'a str, &'a str);

impl Finding<'_> {
    fn key(&self) -> Key<'_> {
        (
            &self.advisory.id,
            &self.of.ecosystem,
            &self.of.name,
            &self.of.version,
        )
    }

    /// The gravest first, and in one order whatever order they were read in.
    fn rank(&self) -> (bool, usize, Key<'_>) {
        let severity = ["critical", "high", "moderate", "low"]
            .iter()
            .position(|one| self.advisory.severity == Some(one))
            .unwrap_or(usize::MAX);
        (self.state != "affected", severity, self.key())
    }

    /// Its row, under the id it stands by already, if it does.
    fn row(&self, id: Option<&&str>) -> Value {
        json!({
            "id": id, "advisory_id": self.advisory.id, "revision": self.revision,
            "ecosystem": self.of.ecosystem, "name": self.of.name, "version": self.of.version, "source": self.of.source,
            "direct": self.of.direct, "dev": self.of.dev, "path": self.of.path,
            "state": self.state, "uncertain": self.uncertain, "fixed": self.fixed,
        })
    }
}

/// What stands of a repository, as the last judgement left it.
struct Open {
    id: String,
    advisory: String,
    ecosystem: String,
    name: String,
    version: String,
    state: String,
    uncertain: Option<String>,
    withdrawn: bool,
}

/// Every advisory that names a version these state, the gravest first.
fn judge<'a>(stated: &'a [Stated], known: &'a [(Advisory, String)]) -> Vec<Finding<'a>> {
    let mut named: HashMap<(&str, &str), Vec<&(Advisory, String)>> = HashMap::new();
    for one in known {
        let packages: HashSet<_> = one
            .0
            .affected
            .iter()
            .map(|affected| (affected.ecosystem, affected.name.as_str()))
            .collect();
        for package in packages {
            named.entry(package).or_default().push(one);
        }
    }
    let mut found = Vec::new();
    for of in stated {
        let key = name_key(&of.ecosystem, &of.name);
        let naming = named.get(&(of.ecosystem.as_str(), key.as_str()));
        for (advisory, revision) in naming.into_iter().flatten() {
            let installed = of.source != "range";
            let (state, uncertain, fixed) =
                match advisory.judge(&of.ecosystem, &of.name, &of.version, installed) {
                    Answer::NotAffected => continue,
                    Answer::Affected { fixed } => ("affected", None, fixed),
                    Answer::MayBe(why) => ("possible", Some(why.code()), None),
                };
            found.push(Finding {
                advisory,
                revision,
                of,
                state,
                uncertain,
                fixed: fixed.filter(|fixed| fixed.len() <= 128),
            });
        }
    }
    found.sort_by(|a, b| a.rank().cmp(&b.rank()));
    found
}

/// Whose latest inventory was not judged against the feed as it is, the one
/// longest without a judgement first: all of them, or the one `$1` names. Only
/// a repository its owner has selected is: what is kept of one let go of stays
/// as it was.
const DUE: &str = "SELECT r.asset_id::text AS asset_id, r.workspace_id::text AS workspace_id, s.scan_id::text AS scan_id, s.attempts, f.seq,
            f.as_of::text AS as_of, COALESCE(j.scan_id = s.scan_id, false) AS same_inventory,
            COALESCE(s.coverage -> 'complete' = 'true'::jsonb AND s.coverage -> 'treeTruncated' = 'false'::jsonb, false) AND i.kept = i.listed AS whole
       FROM nv_advisory_feed f
       JOIN nv_asset_repositories r ON f.seq > 0 AND r.asset_id = COALESCE($1::uuid, r.asset_id)
        AND EXISTS (SELECT 1 FROM nv_asset_grants g WHERE g.asset_id = r.asset_id AND g.state = 'verified')
      CROSS JOIN LATERAL (
            SELECT s.scan_id, s.attempts, s.coverage FROM nv_code_scans s
             WHERE s.workspace_id = r.workspace_id AND s.asset_id = r.asset_id AND s.state = 'succeeded'
             ORDER BY s.finished_at DESC, s.scan_id LIMIT 1) s
       JOIN nv_code_scan_inventories i ON i.scan_id = s.scan_id AND i.attempt = s.attempts
       LEFT JOIN nv_asset_advisory_judgements j ON j.asset_id = r.asset_id
      WHERE j.asset_id IS NULL OR j.scan_id <> s.scan_id OR j.seq <> f.seq
      ORDER BY j.judged_at NULLS FIRST, r.asset_id
      LIMIT $2";

impl AssetStore {
    /// Keeps what a feed states: each advisory its database changed since, and
    /// the feed's own date. One dated no later than what is kept, or ahead of
    /// the clock, is not taken, and why is kept beside what was.
    ///
    /// # Errors
    ///
    /// Any [`StoreError`].
    pub async fn take_feed(&self, feed: Feed) -> Result<Taken, StoreError> {
        self.transact(Scope::System, move |c| {
            Box::pin(async move { Ok(Ok(take(c, &feed).await?)) })
        })
        .await?
        .map_err(|_| StoreError::Unavailable)
    }

    /// Keeps that the feed's file was looked at and holds nothing new, or why
    /// it could not be read. What was last taken stays.
    ///
    /// # Errors
    ///
    /// Any [`StoreError`].
    pub async fn feed_checked(&self, problem: Option<&'static str>) -> Result<(), StoreError> {
        self.transact(Scope::System, move |c| {
            Box::pin(async move { Ok(Ok(checked(c, problem).await?)) })
        })
        .await?
        .map_err(|_| StoreError::Unavailable)
    }

    /// The repositories that are to be judged, the one longest without a
    /// judgement first.
    ///
    /// # Errors
    ///
    /// Any [`StoreError`].
    pub async fn to_judge(&self, limit: i64) -> Result<Vec<String>, StoreError> {
        self.snapshot(Scope::System, move |c| {
            Box::pin(async move {
                let due = sqlx::query(DUE)
                    .bind(None::<String>)
                    .bind(limit)
                    .fetch_all(&mut *c)
                    .await?;
                Ok(Ok(due
                    .iter()
                    .map(|row| row.try_get("asset_id"))
                    .collect::<Result<_, _>>()?))
            })
        })
        .await?
        .map_err(|_| StoreError::Unavailable)
    }

    /// Judges a repository, if it still is to be judged once no other plane is
    /// at it.
    ///
    /// # Errors
    ///
    /// Any [`StoreError`]; nothing of the judgement is kept then.
    pub async fn judge(
        &self,
        asset: &str,
        correlation: &str,
    ) -> Result<Option<Judged>, StoreError> {
        let (asset, correlation) = (asset.to_owned(), correlation.to_owned());
        self.transact(Scope::System, move |c| {
            Box::pin(async move { Ok(Ok(judge_one(c, &asset, &correlation).await?)) })
        })
        .await?
        .map_err(|_| StoreError::Unavailable)
    }
}

/// Writes down that the feed's file was looked at, and what was wrong with it.
async fn checked(c: &mut sqlx::PgConnection, problem: Option<&str>) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO nv_advisory_feed(feed, checked_at, problem) VALUES (true, clock_timestamp(), $1)
         ON CONFLICT (feed) DO UPDATE SET checked_at = EXCLUDED.checked_at, problem = EXCLUDED.problem",
    )
    .bind(problem)
    .execute(&mut *c)
    .await?;
    Ok(())
}

async fn take(c: &mut sqlx::PgConnection, feed: &Feed) -> Result<Taken, sqlx::Error> {
    // Its row is held from here on, so two planes take one after the other.
    checked(c, None).await?;
    let ids: Vec<&str> = feed.advisories.iter().map(|(one, _)| &*one.id).collect();
    let bytes = feed
        .advisories
        .iter()
        .fold(0_usize, |sum, (_, text)| sum.saturating_add(text.len()));
    let now = sqlx::query(
        "SELECT COALESCE(digest = $1, false) AS same, COALESCE($2::timestamptz <= as_of, false) AS older,
                $2::timestamptz > clock_timestamp() + $3 * interval '1 minute' AS ahead,
                (SELECT count(*) FILTER (WHERE advisory_id <> ALL($4)) + cardinality($4) > $5 OR COALESCE(sum(pg_column_size(record)), 0) + $6 > $7
                   FROM nv_advisories) AS too_many
           FROM nv_advisory_feed",
    )
    .bind(&feed.digest)
    .bind(&feed.as_of)
    .bind(AHEAD_MINUTES)
    .bind(ids)
    .bind(MAX_ADVISORIES)
    .bind(i64::try_from(bytes).unwrap_or(i64::MAX))
    .bind(MAX_STORED)
    .fetch_one(&mut *c)
    .await?;
    if now.try_get("same")? {
        return Ok(Taken::Same);
    }
    for (column, refused) in [
        ("ahead", "feed_ahead"),
        ("older", "feed_older"),
        ("too_many", "feed_too_large"),
    ] {
        if now.try_get(column)? {
            checked(c, Some(refused)).await?;
            return Ok(Taken::Refused(refused));
        }
    }
    let (mut changed, mut older) = (0_usize, 0_i64);
    for part in feed.advisories.chunks(TAKEN_AT_ONCE) {
        let (new, before) = take_part(c, part).await?;
        changed = changed.saturating_add(new);
        older = older.saturating_add(before);
    }
    sqlx::query("UPDATE nv_advisory_feed SET seq = seq + 1, name = $1, as_of = $2::timestamptz, digest = $3, taken_at = clock_timestamp()")
        .bind(&feed.name)
        .bind(&feed.as_of)
        .bind(&feed.digest)
        .execute(&mut *c)
        .await?;
    Ok(Taken::New { changed, older })
}

/// Keeps what some of a feed's advisories say where their database changed
/// them since: how many did, and how many are stated as they were before.
async fn take_part(
    c: &mut sqlx::PgConnection,
    part: &[(Advisory, String)],
) -> Result<(usize, i64), sqlx::Error> {
    let (mut records, mut packages) = (Vec::new(), Vec::new());
    for (advisory, text) in part {
        records.push(json!({
            "advisory_id": advisory.id, "revision": digest(text), "modified": advisory.modified, "withdrawn": advisory.withdrawn,
            "severity": advisory.severity, "summary": advisory.summary, "aliases": advisory.aliases, "record": text,
        }));
        packages.extend(advisory.affected.iter().map(|affected| {
            json!({ "ecosystem": affected.ecosystem, "name": affected.name, "advisory_id": advisory.id })
        }));
    }
    let records = Value::from(records).to_string();
    let changed: Vec<String> = sqlx::query_scalar(
        "INSERT INTO nv_advisories(advisory_id, revision, modified, withdrawn, severity, summary, aliases, record, taken_seq)
         SELECT g.advisory_id, g.revision, g.modified, g.withdrawn, g.severity, g.summary, g.aliases, g.record, f.seq + 1
           FROM nv_advisory_feed f, jsonb_to_recordset($1::jsonb)
                AS g(advisory_id text, revision text, modified timestamptz, withdrawn timestamptz, severity text, summary text, aliases text[], record text)
         ON CONFLICT (advisory_id) DO UPDATE
            SET revision = EXCLUDED.revision, modified = EXCLUDED.modified, withdrawn = EXCLUDED.withdrawn, severity = EXCLUDED.severity,
                summary = EXCLUDED.summary, aliases = EXCLUDED.aliases, record = EXCLUDED.record, taken_seq = EXCLUDED.taken_seq
          WHERE nv_advisories.modified < EXCLUDED.modified
         RETURNING advisory_id",
    )
    .bind(&records)
    .fetch_all(&mut *c)
    .await?;
    let older: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM jsonb_to_recordset($1::jsonb) AS g(advisory_id text, revision text)
           JOIN nv_advisories a USING (advisory_id) WHERE a.revision <> g.revision",
    )
    .bind(&records)
    .fetch_one(&mut *c)
    .await?;
    sqlx::query("DELETE FROM nv_advisory_packages WHERE advisory_id = ANY($1)")
        .bind(&changed)
        .execute(&mut *c)
        .await?;
    sqlx::query(
        "INSERT INTO nv_advisory_packages(ecosystem, name, advisory_id)
         SELECT p.ecosystem, p.name, p.advisory_id FROM jsonb_to_recordset($1::jsonb) AS p(ecosystem text, name text, advisory_id text)
          WHERE p.advisory_id = ANY($2)
         ON CONFLICT DO NOTHING",
    )
    .bind(Value::from(packages).to_string())
    .bind(&changed)
    .execute(&mut *c)
    .await?;
    Ok((changed.len(), older))
}

#[allow(clippy::too_many_lines)] // one judgement, in the order it is made
async fn judge_one(
    c: &mut sqlx::PgConnection,
    asset: &str,
    correlation: &str,
) -> Result<Option<Judged>, sqlx::Error> {
    // Waited for, and only then asked whether it is still to be judged.
    sqlx::query("SELECT pg_advisory_xact_lock(hashtext('nv.advisory-judgement'), hashtext($1))")
        .bind(asset)
        .execute(&mut *c)
        .await?;
    let due = sqlx::query(DUE)
        .bind(asset)
        .bind(1_i64)
        .fetch_optional(&mut *c)
        .await?;
    let Some(due) = due else {
        return Ok(None);
    };
    let (workspace, scan): (String, String) =
        (due.try_get("workspace_id")?, due.try_get("scan_id")?);
    let (seq, as_of): (i64, String) = (due.try_get("seq")?, due.try_get("as_of")?);
    let whole: bool = due.try_get("whole")?;
    let brought = if due.try_get("same_inventory")? {
        "advisory"
    } else {
        "inventory"
    };
    let stated = stated(c, &scan, due.try_get("attempts")?).await?;
    let known = known(c, &stated).await?;
    let open = open(c, asset).await?;

    let found = judge(&stated, &known);
    let by_key: HashMap<Key<'_>, &Finding<'_>> = found.iter().map(|one| (one.key(), one)).collect();
    let declared: HashSet<(&str, &str, &str)> = stated
        .iter()
        .map(|of| (&*of.ecosystem, &*of.name, &*of.version))
        .collect();
    let (mut ended, mut standing) = (Vec::new(), HashMap::new());
    for one in &open {
        let key: Key<'_> = (&one.advisory, &one.ecosystem, &one.name, &one.version);
        let as_before = by_key
            .get(&key)
            .is_some_and(|now| now.state == one.state && now.uncertain == one.uncertain.as_deref());
        let why = if as_before {
            standing.insert(key, one.id.as_str());
            continue;
        } else if one.withdrawn {
            "withdrawn"
        } else if declared.contains(&(&*one.ecosystem, &*one.name, &*one.version)) {
            "corrected"
        } else if whole {
            "not_declared"
        } else {
            // It may only not have been read: what was found stays as it was.
            continue;
        };
        ended.push(json!({ "id": one.id, "why": why }));
    }
    // What stands keeps its row, and what is new has one while there is room.
    let (kept, new): (Vec<&Finding<'_>>, Vec<_>) = found
        .iter()
        .partition(|one| standing.contains_key(&one.key()));
    let kept: Vec<Value> = kept
        .iter()
        .map(|one| one.row(standing.get(&one.key())))
        .collect();
    let begun: Vec<Value> = new
        .iter()
        .take(MAX_KEPT.saturating_sub(kept.len()))
        .map(|one| one.row(None))
        .collect();
    let judged = Judged {
        begun: begun.len(),
        ended: ended.len(),
    };
    let count = |n: usize| i32::try_from(n).unwrap_or(i32::MAX);
    let rows = count(kept.len().saturating_add(begun.len()));
    write(c, [asset, &workspace, &scan, brought], [ended, kept, begun]).await?;
    sqlx::query(
        "INSERT INTO nv_asset_advisory_judgements(asset_id, workspace_id, scan_id, seq, as_of, whole, components, found, kept)
         VALUES ($1::uuid, $2::uuid, $3::uuid, $4, $5::timestamptz, $6, $7, $8, $9)
         ON CONFLICT (asset_id) DO UPDATE SET scan_id = EXCLUDED.scan_id, seq = EXCLUDED.seq, as_of = EXCLUDED.as_of, whole = EXCLUDED.whole,
                components = EXCLUDED.components, found = EXCLUDED.found, kept = EXCLUDED.kept, judged_at = clock_timestamp()",
    )
    .bind(asset)
    .bind(&workspace)
    .bind(&scan)
    .bind(seq)
    .bind(as_of)
    .bind(whole)
    .bind(count(stated.len()))
    .bind(count(found.len()))
    .bind(rows)
    .execute(&mut *c)
    .await?;
    if judged.begun > 0 || judged.ended > 0 {
        sqlx::query(
            "INSERT INTO nv_asset_audit(audit_id, workspace_id, at, stage, decision, reason, correlation_id, asset_id, job_id, advisories_begun, advisories_ended)
             VALUES (gen_random_uuid(), $2::uuid, clock_timestamp(), 'advisory', 'record', $7 || '_changed', $4, $1::uuid, $3::uuid, $5, $6)",
        )
        .bind(asset)
        .bind(&workspace)
        .bind(&scan)
        .bind(correlation)
        .bind(count(judged.begun))
        .bind(count(judged.ended))
        .bind(brought)
        .execute(&mut *c)
        .await?;
    }
    Ok(Some(judged))
}

/// The versions an inventory states.
async fn stated(
    c: &mut sqlx::PgConnection,
    scan: &str,
    attempt: i32,
) -> Result<Vec<Stated>, sqlx::Error> {
    sqlx::query(
        "SELECT ecosystem, name, version, source, direct, dev, path FROM nv_code_scan_components
          WHERE scan_id = $1::uuid AND attempt = $2 ORDER BY ordinal",
    )
    .bind(scan)
    .bind(attempt)
    .fetch_all(&mut *c)
    .await?
    .iter()
    .map(|row| {
        Ok(Stated {
            ecosystem: row.try_get("ecosystem")?,
            name: row.try_get("name")?,
            version: row.try_get("version")?,
            source: row.try_get("source")?,
            direct: row.try_get("direct")?,
            dev: row.try_get("dev")?,
            path: row.try_get("path")?,
        })
    })
    .collect()
}

/// The advisories that name a package of theirs, each with its revision.
async fn known(
    c: &mut sqlx::PgConnection,
    stated: &[Stated],
) -> Result<Vec<(Advisory, String)>, sqlx::Error> {
    let packages: HashSet<(&str, String)> = stated
        .iter()
        .map(|of| (of.ecosystem.as_str(), name_key(&of.ecosystem, &of.name)))
        .collect();
    let (ecosystems, names): (Vec<&str>, Vec<String>) = packages.into_iter().unzip();
    let (mut known, mut after): (Vec<(Advisory, String)>, String) = (Vec::new(), String::new());
    loop {
        // A part at a time: a record is far larger than what is read of it.
        let part = sqlx::query(
            "SELECT a.advisory_id, a.record, a.revision FROM nv_advisories a
              WHERE a.withdrawn IS NULL AND a.advisory_id > $3 AND a.advisory_id IN (
                    SELECT p.advisory_id FROM nv_advisory_packages p
                      JOIN unnest($1::text[], $2::text[]) AS w(ecosystem, name) ON p.ecosystem = w.ecosystem AND p.name = w.name)
              ORDER BY a.advisory_id LIMIT $4",
        )
        .bind(&ecosystems)
        .bind(&names)
        .bind(&after)
        .bind(RECORDS_AT_ONCE)
        .fetch_all(&mut *c)
        .await?;
        for row in &part {
            // It was read before it was kept. One this build cannot read has the
            // judgement fail: what stood stays, and is said to be of before.
            let record: String = row.try_get("record")?;
            let advisory = serde_json::from_str(&record)
                .ok()
                .and_then(|record: Value| Advisory::read(&record))
                .ok_or_else(|| sqlx::Error::Decode("an advisory".into()))?;
            known.push((advisory, row.try_get("revision")?));
            after = row.try_get("advisory_id")?;
        }
        if i64::try_from(part.len()).unwrap_or(i64::MAX) < RECORDS_AT_ONCE {
            return Ok(known);
        }
    }
}

async fn open(c: &mut sqlx::PgConnection, asset: &str) -> Result<Vec<Open>, sqlx::Error> {
    sqlx::query(
        "SELECT o.judgement_id::text AS id, o.advisory_id, o.ecosystem, o.name, o.version, o.state, o.uncertain, a.withdrawn IS NOT NULL AS withdrawn
           FROM nv_asset_advisories o JOIN nv_advisories a USING (advisory_id)
          WHERE o.asset_id = $1::uuid AND o.ended_at IS NULL",
    )
    .bind(asset)
    .fetch_all(&mut *c)
    .await?
    .iter()
    .map(|row| {
        Ok(Open {
            id: row.try_get("id")?,
            advisory: row.try_get("advisory_id")?,
            ecosystem: row.try_get("ecosystem")?,
            name: row.try_get("name")?,
            version: row.try_get("version")?,
            state: row.try_get("state")?,
            uncertain: row.try_get("uncertain")?,
            withdrawn: row.try_get("withdrawn")?,
        })
    })
    .collect()
}

/// Ends what no longer stands, brings what still does up to date, and begins
/// what is new, in that order: a judgement that changed is both.
async fn write(
    c: &mut sqlx::PgConnection,
    [asset, workspace, scan, brought]: [&str; 4],
    [ended, kept, begun]: [Vec<Value>; 3],
) -> Result<(), sqlx::Error> {
    if !ended.is_empty() {
        sqlx::query(
            "UPDATE nv_asset_advisories o SET ended_at = clock_timestamp(), ended_reason = e.why
               FROM jsonb_to_recordset($1::jsonb) AS e(id uuid, why text) WHERE o.judgement_id = e.id",
        )
        .bind(Value::from(ended).to_string())
        .execute(&mut *c)
        .await?;
    }
    if !kept.is_empty() {
        sqlx::query(
            "UPDATE nv_asset_advisories o
                SET revision = k.revision, source = k.source, direct = k.direct, dev = k.dev, path = k.path, fixed = k.fixed, scan_id = $2::uuid
               FROM jsonb_to_recordset($1::jsonb) AS k(id uuid, revision text, source text, direct boolean, dev boolean, path text, fixed text)
              WHERE o.judgement_id = k.id",
        )
        .bind(Value::from(kept).to_string())
        .bind(scan)
        .execute(&mut *c)
        .await?;
    }
    if !begun.is_empty() {
        sqlx::query(
            "INSERT INTO nv_asset_advisories(judgement_id, workspace_id, asset_id, scan_id, advisory_id, revision, ecosystem, name, version, source,
                                             direct, dev, path, state, uncertain, fixed, brought)
             SELECT gen_random_uuid(), $2::uuid, $3::uuid, $4::uuid, b.advisory_id, b.revision, b.ecosystem, b.name, b.version, b.source,
                    b.direct, b.dev, b.path, b.state, b.uncertain, b.fixed, $5
               FROM jsonb_to_recordset($1::jsonb) AS b(advisory_id text, revision text, ecosystem text, name text, version text, source text,
                    direct boolean, dev boolean, path text, state text, uncertain text, fixed text)",
        )
        .bind(Value::from(begun).to_string())
        .bind(workspace)
        .bind(asset)
        .bind(scan)
        .bind(brought)
        .execute(&mut *c)
        .await?;
    }
    Ok(())
}

/// What is known of an asset by advisories, for the read of its dependencies;
/// `scan` is its latest that succeeded.
pub(crate) async fn known_of(
    c: &mut sqlx::PgConnection,
    [workspace, asset, scan]: [&str; 3],
) -> Result<Known, sqlx::Error> {
    let feed = sqlx::query(sqlx::AssertSqlSafe(format!(
        "SELECT name, to_char(as_of AT TIME ZONE 'UTC', {TIME}) AS as_of, to_char(taken_at AT TIME ZONE 'UTC', {TIME}) AS taken_at,
                to_char(checked_at AT TIME ZONE 'UTC', {TIME}) AS checked_at, problem, COALESCE(as_of < now() - $1 * interval '1 day', false) AS old,
                checked_at > now() - $2 * interval '1 minute' AS looked_at
           FROM nv_advisory_feed"
    )))
    .bind(OLD_DAYS)
    .bind(LOOKED_MINUTES)
    .fetch_optional(&mut *c)
    .await?
    .as_ref()
    .map(standing_of)
    .transpose()?;
    let judged = sqlx::query(sqlx::AssertSqlSafe(format!(
        "SELECT j.scan_id::text AS scan_id, to_char(j.as_of AT TIME ZONE 'UTC', {TIME}) AS as_of, to_char(j.judged_at AT TIME ZONE 'UTC', {TIME}) AS judged_at,
                j.seq = f.seq AND j.scan_id = $3::uuid AS current, j.whole, j.components, j.found, j.kept
           FROM nv_asset_advisory_judgements j, nv_advisory_feed f WHERE j.workspace_id = $1::uuid AND j.asset_id = $2::uuid"
    )))
    .bind(workspace)
    .bind(asset)
    .bind(scan)
    .fetch_optional(&mut *c)
    .await?
    .as_ref()
    .map(judgement_of)
    .transpose()?;
    let of = [workspace, asset, scan];
    let most = i64::try_from(MAX_KEPT).unwrap_or(i64::MAX);
    let gravest = "o.state, array_position(ARRAY['critical', 'high', 'moderate', 'low'], a.severity) NULLS LAST";
    Ok(Known {
        feed,
        judged,
        found: rows(c, of, ["o.ended_at IS NULL", gravest], most).await?,
        ended: rows(
            c,
            of,
            ["o.ended_at IS NOT NULL", "o.ended_at DESC"],
            MAX_ENDED,
        )
        .await?,
    })
}

async fn rows(
    c: &mut sqlx::PgConnection,
    [workspace, asset, scan]: [&str; 3],
    [which, order]: [&str; 2],
    limit: i64,
) -> Result<Vec<Found>, sqlx::Error> {
    sqlx::query(sqlx::AssertSqlSafe(format!(
        "SELECT o.judgement_id::text AS judgement_id, o.advisory_id, a.aliases, a.severity, a.summary,
                to_char(a.modified AT TIME ZONE 'UTC', {TIME}) AS modified, o.ecosystem, o.name, o.version, o.source, o.direct, o.dev, o.path,
                o.state, o.uncertain, o.fixed, o.brought, to_char(o.since AT TIME ZONE 'UTC', {TIME}) AS since, o.scan_id = j.scan_id AS stated,
                EXISTS (SELECT 1 FROM nv_code_scan_finding_advisories n WHERE n.scan_id = $3::uuid AND n.advisory_id = ANY(a.aliases || a.advisory_id)) AS in_findings,
                to_char(o.ended_at AT TIME ZONE 'UTC', {TIME}) AS ended_at, o.ended_reason
           FROM nv_asset_advisories o
           JOIN nv_advisories a USING (advisory_id)
           JOIN nv_asset_advisory_judgements j ON j.asset_id = o.asset_id
          WHERE o.workspace_id = $1::uuid AND o.asset_id = $2::uuid AND {which}
          ORDER BY {order}, o.advisory_id, o.ecosystem, o.name, o.version, o.judgement_id
          LIMIT {limit}"
    )))
    .bind(workspace)
    .bind(asset)
    .bind(scan)
    .fetch_all(&mut *c)
    .await?
    .iter()
    .map(found_of)
    .collect()
}

fn standing_of(row: &PgRow) -> Result<Standing, sqlx::Error> {
    Ok(Standing {
        name: row.try_get("name")?,
        as_of: row.try_get("as_of")?,
        taken_at: row.try_get("taken_at")?,
        checked_at: row.try_get("checked_at")?,
        problem: row.try_get("problem")?,
        old: row.try_get("old")?,
        looked_at: row.try_get("looked_at")?,
    })
}

fn judgement_of(row: &PgRow) -> Result<Judgement, sqlx::Error> {
    Ok(Judgement {
        scan_id: row.try_get("scan_id")?,
        as_of: row.try_get("as_of")?,
        judged_at: row.try_get("judged_at")?,
        current: row.try_get("current")?,
        whole: row.try_get("whole")?,
        components: row.try_get("components")?,
        found: row.try_get("found")?,
        kept: row.try_get("kept")?,
    })
}

fn found_of(row: &PgRow) -> Result<Found, sqlx::Error> {
    Ok(Found {
        judgement_id: row.try_get("judgement_id")?,
        advisory_id: row.try_get("advisory_id")?,
        aliases: row.try_get("aliases")?,
        severity: row.try_get("severity")?,
        summary: row.try_get("summary")?,
        modified: row.try_get("modified")?,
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
        since: row.try_get("since")?,
        brought: row.try_get("brought")?,
        stated: row.try_get("stated")?,
        in_findings: row.try_get("in_findings")?,
        ended_at: row.try_get("ended_at")?,
        ended_reason: row.try_get("ended_reason")?,
    })
}
