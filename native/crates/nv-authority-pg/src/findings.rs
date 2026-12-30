//! Findings across an asset's scans, and what its owner decided about them
//! (NX-6, migration 042).
//!
//! A finding is known by Uranus's fingerprint, which does not move with the
//! commit: the same weakness at a later commit is the same finding. The
//! latest succeeded scan of each asset is what is found now; the one before
//! it says whether a finding is new or persisting. A finding is called new,
//! and one an earlier scan held is called no longer found, only when the
//! scans that say so read the whole commit under the same rules; otherwise
//! it was first reported, or not seen, or not reported by the rules now.
//! Every succeeded scan that found it is an occurrence, and the first says
//! since when.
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

use crate::advisories::{Compared, KnownCount, counted};
use crate::assets::{AssetStore, Outcome, PLANNED_BY_VALUES, Refused, Scope, selected};
use crate::head::{HEAD_COLUMNS, Head, head_of};
use crate::scans::{ADVISORY_COLUMNS, Finding, RETRY_BACKOFF_SECONDS, finding_of, standing};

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
    /// `persisting` (the scan before found it too), `first_scan` (no scan
    /// before), `returned` (an earlier scan found it, and the one before did
    /// not), `new` (never found, and the scan before read the whole commit
    /// under the same rules, and looked for it), or `first_reported` (never
    /// found, and the scan before read less, under other rules, or without the
    /// source it comes from; or found or not, and the scan before was silent of
    /// what the repository waives: so since when is not known).
    pub trend: String,
    pub disposition: Option<Disposition>,
}

/// How many succeeded scans before an asset's latest one read looks through
/// for findings the latest does not hold.
pub const HISTORY: i64 = 20;

/// A finding one of the asset's last [`HISTORY`] scans held and the latest does not.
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
    /// When the first succeeded scan that found it finished.
    pub first_seen: String,
    /// When the last scan that found it finished.
    pub last_seen: String,
    /// `no_longer_found`: a scan since then read the whole commit under the
    /// rules that last found it, looked for it, and did not find it. Without
    /// one: `rules_changed` when the latest scan read the whole commit, under
    /// other rules, and `not_seen` when the latest did not read it all, is
    /// silent of what the repository waives, or did not ask or had no answer
    /// from the source it comes from, which is not the same as fixed.
    pub state: String,
    /// For one no longer found: when the first such scan finished.
    pub not_found_at: Option<String>,
}

/// The most assets one read assesses.
pub const MAX_ASSETS: i64 = 1_000;

/// One scan of an asset, as an assessment names it: what ran, how it ended,
/// and where an attempt that did not succeed stopped.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ScanRecord {
    pub scan_id: String,
    /// `queued`, `running`, `succeeded`, `failed`, `cancelled` or `fenced`.
    pub state: String,
    pub reason: String,
    pub commit: String,
    pub engine: String,
    pub engine_version: String,
    /// The ruleset admitted (its label) and the digest the worker declared at its claim.
    pub ruleset: String,
    pub ruleset_digest: Option<String>,
    pub attempts: i32,
    pub max_attempts: i32,
    pub requested_at: String,
    pub started_at: Option<String>,
    pub finished_at: Option<String>,
    pub finding_count: Option<i32>,
    pub failed_stage: Option<String>,
    /// For a running scan whose last attempt's lease lapsed, with attempts
    /// left and not asked to stop: when it may be claimed again (the claim's
    /// own test). Else none.
    pub retry_at: Option<String>,
    /// For a running scan whose latest attempt's lease lapsed: when it did.
    /// None while an attempt holds it, after an earlier one lapsed too.
    pub lapsed_at: Option<String>,
}

/// What a succeeded scan read, in the numbers its coverage gives.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CoverageSummary {
    /// As published, which the store refused to let overstate what was released.
    pub complete: bool,
    /// Whether what the repository waives is among its findings. A result from
    /// before that was listed (ADR-130) left it out without a word.
    pub waived: bool,
    pub limits: Vec<String>,
    pub eligible: i64,
    pub read: i64,
    /// Paths of a kind the scanner does not read; none for a scan published
    /// before coverage was counted by class.
    pub unsupported: Option<i64>,
    /// Eligible files too large to read.
    pub oversize: i64,
    pub unreadable: i64,
    /// The days by severity the run applied, and whose, as the worker
    /// published them; none when the scan was published before they
    /// were kept, or the run did not read the repository's audit
    /// policy file.
    pub sla: Option<Sla>,
}

/// An SLA clock: whole days, 1 to 365, by severity, and whose they are.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct Sla {
    pub critical: i32,
    pub serious: i32,
    pub warning: i32,
    pub source: SlaSource,
}

/// Whose days a clock holds: the repository's audit policy file, or the
/// defaults for a file that could not be read (`invalid`) or none at all.
/// Days published before the source was kept were the file's own.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum SlaSource {
    Repository,
    Invalid,
    Default,
}

/// A succeeded scan with its coverage.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Succeeded {
    #[serde(flatten)]
    pub scan: ScanRecord,
    pub coverage: CoverageSummary,
}

/// An asset in scope of the assessment: selected now, or scanned before,
/// with its latest scan whatever its end, and its latest that succeeded.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Assessed {
    pub asset_id: String,
    pub full_name: String,
    pub default_branch: String,
    /// `listed` while the installation still lists it, `removed` once not.
    pub presence: String,
    /// Whether its owner selected it and the selection still stands: neither
    /// deselected nor revoked, whatever its proof's time.
    pub selected: bool,
    /// Whether an authority covers it now: a selection within its time under
    /// a verified connection, as the relationships read asks it. A selected
    /// asset without one (its installation suspended, its proof lapsed) is
    /// scanned no more, and what is shown of it is not current.
    pub authority_current: bool,
    /// Where its branch was when GitHub was last asked, if it was.
    pub head: Option<Head>,
    pub latest_scan: Option<ScanRecord>,
    pub latest_succeeded: Option<Succeeded>,
    /// What the deployment's feed of advisories says of its packages (057),
    /// none before it was judged by one.
    pub known: Option<KnownCount>,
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
    /// Every asset selected now or scanned before, by name, with how its
    /// latest scan ended: the assessment the findings are a part of.
    pub assets: Vec<Assessed>,
    /// More such assets exist than the first [`MAX_ASSETS`] returned here.
    pub assets_truncated: bool,
}

/// How long a value is as JSON, and past any limit if it cannot be written.
pub(crate) fn size<T: Serialize>(value: &T) -> usize {
    serde_json::to_vec(value).map_or(usize::MAX, |bytes| bytes.len())
}

/// Cuts rows to the first that fit in `limit` bytes as a JSON array, and
/// says whether any were cut.
pub(crate) fn fit<T: Serialize>(rows: &mut Vec<T>, limit: usize) -> bool {
    let mut held = 2_usize;
    let keep = rows
        .iter()
        .take_while(|row| {
            held = held.saturating_add(size(row)).saturating_add(1);
            held <= limit
        })
        .count();
    let cut = keep < rows.len();
    rows.truncate(keep);
    cut
}

impl Standing {
    /// The standing cut to an answer of about `limit` bytes, as the caps cut
    /// it: the most severe findings are kept, the flags say what was cut, and
    /// every asset stays, with its scan's own count of findings, so a reader
    /// can tell which asset's are not all here and ask for that asset alone.
    /// What is no longer found is kept an eighth of the room, or what the
    /// findings leave.
    #[must_use]
    pub fn within(mut self, limit: usize) -> Self {
        let room = limit.saturating_sub(size(&self.assets));
        let kept = size(&self.resolved).min(room / 8);
        self.tracked_truncated |= fit(&mut self.tracked, room.saturating_sub(kept));
        let left = room.saturating_sub(size(&self.tracked));
        self.resolved_truncated |= fit(&mut self.resolved, left);
        self
    }
}

/// A scan's columns under a prefix (`l_` the latest, `s_` the latest that
/// succeeded), from the row the lateral join `alias` names.
fn scan_columns(alias: &str, p: &str) -> String {
    format!(
        "{alias}.scan_id::text AS {p}scan_id, {alias}.state AS {p}state, {alias}.reason AS {p}reason, {alias}.commit_sha AS {p}commit,
         {alias}.engine AS {p}engine, {alias}.engine_version AS {p}engine_version, {alias}.ruleset AS {p}ruleset,
         {alias}.ruleset_digest AS {p}ruleset_digest, {alias}.attempts AS {p}attempts, {alias}.max_attempts AS {p}max_attempts,
         to_char({alias}.requested_at AT TIME ZONE 'UTC', {TIME}) AS {p}requested_at,
         to_char({alias}.started_at AT TIME ZONE 'UTC', {TIME}) AS {p}started_at,
         to_char({alias}.finished_at AT TIME ZONE 'UTC', {TIME}) AS {p}finished_at,
         {alias}.finding_count AS {p}finding_count,
         CASE WHEN {alias}.state = 'running' AND {alias}.lease_expires_at < clock_timestamp()
              THEN {alias}.stage ELSE {alias}.failed_stage END AS {p}failed_stage,
         to_char(CASE WHEN {alias}.state = 'running' AND {alias}.lease_expires_at < clock_timestamp()
                           AND {alias}.attempts < {alias}.max_attempts AND NOT {alias}.cancel_requested
                      THEN {alias}.lease_expires_at + {alias}.attempts * make_interval(secs => {RETRY_BACKOFF_SECONDS}) END
                 AT TIME ZONE 'UTC', {TIME}) AS {p}retry_at,
         to_char(CASE WHEN {alias}.state = 'running' AND {alias}.lease_expires_at < clock_timestamp()
                      THEN {alias}.lease_expires_at END AT TIME ZONE 'UTC', {TIME}) AS {p}lapsed_at"
    )
}

fn scan_record(row: &PgRow, p: &str) -> Result<Option<ScanRecord>, sqlx::Error> {
    let get = |column: &str| format!("{p}{column}");
    let Some(scan_id) = row.try_get::<Option<String>, _>(get("scan_id").as_str())? else {
        return Ok(None);
    };
    Ok(Some(ScanRecord {
        scan_id,
        state: row.try_get(get("state").as_str())?,
        reason: row.try_get(get("reason").as_str())?,
        commit: row.try_get(get("commit").as_str())?,
        engine: row.try_get(get("engine").as_str())?,
        engine_version: row.try_get(get("engine_version").as_str())?,
        ruleset: row.try_get(get("ruleset").as_str())?,
        ruleset_digest: row.try_get(get("ruleset_digest").as_str())?,
        attempts: row.try_get(get("attempts").as_str())?,
        max_attempts: row.try_get(get("max_attempts").as_str())?,
        requested_at: row.try_get(get("requested_at").as_str())?,
        started_at: row.try_get(get("started_at").as_str())?,
        finished_at: row.try_get(get("finished_at").as_str())?,
        finding_count: row.try_get(get("finding_count").as_str())?,
        failed_stage: row.try_get(get("failed_stage").as_str())?,
        retry_at: row.try_get(get("retry_at").as_str())?,
        lapsed_at: row.try_get(get("lapsed_at").as_str())?,
    }))
}

fn assessed_of(row: &PgRow) -> Result<Assessed, sqlx::Error> {
    let latest_succeeded = match scan_record(row, "s_")? {
        Some(scan) => Some(Succeeded {
            scan,
            coverage: CoverageSummary {
                complete: row.try_get("complete")?,
                waived: row.try_get("lists_waived")?,
                limits: row.try_get("limits")?,
                eligible: row.try_get("eligible")?,
                read: row.try_get("read")?,
                unsupported: row.try_get("unsupported")?,
                oversize: row.try_get("oversize")?,
                unreadable: row.try_get("unreadable")?,
                sla: match (
                    row.try_get("sla_critical")?,
                    row.try_get("sla_serious")?,
                    row.try_get("sla_warning")?,
                ) {
                    (Some(critical), Some(serious), Some(warning)) => Some(Sla {
                        critical,
                        serious,
                        warning,
                        source: match row.try_get::<Option<String>, _>("sla_source")?.as_deref() {
                            Some("default") => SlaSource::Default,
                            Some("invalid") => SlaSource::Invalid,
                            _ => SlaSource::Repository,
                        },
                    }),
                    _ => None,
                },
            },
        }),
        None => None,
    };
    Ok(Assessed {
        asset_id: row.try_get("asset_id")?,
        full_name: row.try_get("full_name")?,
        default_branch: row.try_get("default_branch")?,
        presence: row.try_get("presence")?,
        selected: row.try_get("selected")?,
        authority_current: row.try_get("authority_current")?,
        head: head_of(row)?,
        latest_scan: scan_record(row, "l_")?,
        latest_succeeded,
        known: match (
            row.try_get("known_affected")?,
            row.try_get("known_possible")?,
            row.try_get("known_packages")?,
        ) {
            (Some(affected), Some(possible), Some(packages)) => Some(KnownCount {
                affected,
                possible,
                packages,
                current: row.try_get::<Option<bool>, _>("known_current")? == Some(true),
                of_latest: row.try_get::<Option<bool>, _>("known_of_latest")? == Some(true),
                all: row.try_get::<Option<bool>, _>("known_all")? == Some(true),
                compared: Compared::of(row.try_get("known_compared")?),
            }),
            _ => None,
        },
    })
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
/// when `$2` names it), and each finding's latest decision. A credential's id
/// is made under the scan's own scheme (`secret_scheme`: its key and its
/// detectors, ADR-120; none before there was a key), so what two scans say of
/// one compares only under the same scheme, as every finding does only under
/// the same ruleset. `limits` says what a scan could not look for ([`looked`]),
/// and `lists_waived` whether that it is silent means anything ([`LISTS_WAIVED`]).
///
/// Which scans those are is found first, in the index alone: what a scan kept
/// of its coverage is long, and is not opened of all that ever were. Each step
/// is worked out once, and not again for every finding that is joined to it.
pub(crate) fn scopes() -> String {
    format!(
        "WITH newest AS MATERIALIZED (
        SELECT DISTINCT ON (s.asset_id) s.scan_id FROM nv_code_scans s
         WHERE s.workspace_id = $1::uuid AND s.state = 'succeeded' AND ($2::uuid IS NULL OR s.asset_id = $2::uuid)
         ORDER BY s.asset_id, s.finished_at DESC, s.scan_id
     ), latest AS MATERIALIZED (
        SELECT s.scan_id, s.asset_id, s.commit_sha, s.finished_at, s.ruleset_digest, {LISTS_WAIVED} AS lists_waived,
               {LIMITS} AS limits, s.coverage -> 'secrets' ->> 'scheme' AS secret_scheme,
               COALESCE((s.coverage ->> 'complete')::boolean, false) AS complete
          FROM newest JOIN nv_code_scans s ON s.scan_id = newest.scan_id AND s.workspace_id = $1::uuid
     ), older AS MATERIALIZED (
        SELECT DISTINCT ON (s.asset_id) s.scan_id FROM nv_code_scans s JOIN latest l ON l.asset_id = s.asset_id
         WHERE s.workspace_id = $1::uuid AND s.state = 'succeeded' AND s.scan_id <> l.scan_id AND s.finished_at <= l.finished_at
         ORDER BY s.asset_id, s.finished_at DESC, s.scan_id
     ), previous AS MATERIALIZED (
        SELECT s.scan_id, s.asset_id, s.finished_at, s.ruleset_digest, {LISTS_WAIVED} AS lists_waived,
               {LIMITS} AS limits, s.coverage -> 'secrets' ->> 'scheme' AS secret_scheme,
               COALESCE((s.coverage ->> 'complete')::boolean, false) AS complete
          FROM older JOIN nv_code_scans s ON s.scan_id = older.scan_id AND s.workspace_id = $1::uuid
     ), decided AS (
        SELECT DISTINCT ON (d.asset_id, d.finding_id) d.asset_id, d.finding_id, d.disposition, d.reason, d.expires_at, d.decided_at
          FROM nv_code_finding_decisions d
         WHERE d.workspace_id = $1::uuid AND ($2::uuid IS NULL OR d.asset_id = $2::uuid)
         ORDER BY d.asset_id, d.finding_id, d.decided_at DESC, d.decision_id DESC
     ) "
    )
}

/// Whether the scan `s` lists what the repository waives. A result from before
/// that was listed (ADR-130) left such findings out without a word, under the
/// ruleset that is still in force. What it has, it found; that it has not a
/// finding says nothing: neither that this is gone, nor, where a later scan has
/// it, that this is new or came back.
const LISTS_WAIVED: &str = "COALESCE(s.coverage ->> 'waived' = 'listed', false)";

/// The limits of the scan `s`. A result that does not say what it changed is
/// of a release whose worker could not say that licences or registries were
/// not asked: whether they were is not known.
const LIMITS: &str = "COALESCE(s.coverage -> 'limits', '[]'::jsonb) || CASE WHEN s.coverage ? 'change' THEN '[]'::jsonb
                    ELSE '[\"dependency_licences_incomplete\", \"dependency_registry_incomplete\"]'::jsonb END";

/// Whether a scan with these limits looked for what this rule reports. Most
/// rules read the code alone. Some report what a source said of a dependency
/// (OSV, deps.dev, a public registry), and where that source was not asked, or
/// left a question unanswered, a finding that is absent says nothing.
fn looked(rule: &str, limits: &str) -> String {
    let unless = |source: &str| {
        format!(
            "ARRAY['dependency_{source}_not_checked', 'dependency_{source}_incomplete']::text[]"
        )
    };
    format!(
        "NOT COALESCE({limits} ?| CASE WHEN {rule} IN ('DEP-003', 'DEP-005', 'DEP-006') THEN {}
                                       WHEN {rule} IN ('DEP-001', 'DEP-002') THEN {}
                                       WHEN {rule} LIKE 'LIC-%' THEN {}
                                       ELSE ARRAY[]::text[] END, false)",
        unless("advisories"),
        unless("registry"),
        unless("licences"),
    )
}

pub(crate) fn decision_of(row: &PgRow) -> Result<Decision, sqlx::Error> {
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

pub(crate) fn decisions_query(filter: &str) -> String {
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
        first_seen: row.try_get("first_seen")?,
        last_seen: row.try_get("last_seen")?,
        state: row.try_get("state")?,
        not_found_at: row.try_get("not_found_at")?,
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
/// disposition, correlation, deciding principal, asset and finding (045),
/// in that order.
async fn audit_triage(
    c: &mut sqlx::PgConnection,
    [
        workspace,
        disposition,
        correlation,
        principal,
        asset,
        finding,
    ]: [&str; 6],
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO nv_asset_audit(audit_id, workspace_id, stage, decision, reason, correlation_id, actor_principal_id, asset_id, finding_id)
         VALUES (gen_random_uuid(), $1::uuid, 'triage', 'record', $2, $3, $4::uuid, $5::uuid, $6)",
    )
    .bind(workspace)
    .bind(disposition)
    .bind(correlation)
    .bind(principal)
    .bind(asset)
    .bind(finding)
    .execute(&mut *c)
    .await
    .map(|_| ())
}

/// Cuts rows read one past a cap back to the cap, and says whether any were cut.
pub(crate) fn past<T>(rows: &mut Vec<T>, cap: i64) -> bool {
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

/// Every asset selected now or scanned before (of one asset when `asset`
/// names it), by name, with its latest scan and its latest that succeeded.
/// The latest succeeded scan is chosen as SCOPES chooses it, so the
/// assessment and the findings speak of the same scan.
pub(crate) async fn assessed(
    c: &mut sqlx::PgConnection,
    workspace: &str,
    asset: Option<&str>,
) -> Result<Vec<Assessed>, sqlx::Error> {
    sqlx::query(sqlx::AssertSqlSafe(format!(
        "SELECT r.asset_id::text AS asset_id, r.full_name, r.default_branch, r.presence,
                {is_selected} AS selected,
                EXISTS (SELECT 1 FROM nv_asset_grants g
                          JOIN nv_asset_connections c ON c.connection_id = r.connection_id AND c.workspace_id = r.workspace_id
                         WHERE g.workspace_id = r.workspace_id AND g.asset_id = r.asset_id AND g.state = 'verified' AND g.expires_at > now()
                           AND c.state = 'verified') AS authority_current,
                {HEAD_COLUMNS},
                {latest}, {succeeded},
                COALESCE((ss.coverage ->> 'complete')::boolean, false) AS complete, COALESCE(ss.coverage ->> 'waived' = 'listed', false) AS lists_waived,
                ARRAY(SELECT jsonb_array_elements_text(COALESCE(ss.coverage -> 'limits', '[]'::jsonb))) AS limits,
                COALESCE((ss.coverage ->> 'eligible')::int8, 0) AS eligible,
                COALESCE((ss.coverage ->> 'read')::int8, 0) AS read,
                (ss.coverage -> 'ineligible' ->> 'unsupported')::int8 AS unsupported,
                COALESCE((ss.coverage -> 'skipped' ->> 'oversize')::int8, 0) AS oversize,
                COALESCE((ss.coverage ->> 'unreadable')::int8, 0) AS unreadable,
                (ss.coverage -> 'sla' ->> 'critical')::int4 AS sla_critical,
                (ss.coverage -> 'sla' ->> 'serious')::int4 AS sla_serious,
                (ss.coverage -> 'sla' ->> 'warning')::int4 AS sla_warning,
                ss.coverage -> 'sla' ->> 'source' AS sla_source,
                k.known_affected, k.known_possible, k.known_current, k.known_of_latest, k.known_all, k.known_packages, k.known_compared
           FROM nv_asset_repositories r
           LEFT JOIN LATERAL (
             SELECT * FROM nv_code_scans s WHERE s.workspace_id = $1::uuid AND s.asset_id = r.asset_id
              ORDER BY s.requested_at DESC, s.scan_id DESC LIMIT 1) ls ON true
           LEFT JOIN LATERAL (
             SELECT * FROM nv_code_scans s WHERE s.workspace_id = $1::uuid AND s.asset_id = r.asset_id AND s.state = 'succeeded'
              ORDER BY s.finished_at DESC, s.scan_id LIMIT 1) ss ON true
           LEFT JOIN LATERAL ({known}) k ON true
          WHERE r.workspace_id = $1::uuid AND ($2::uuid IS NULL OR r.asset_id = $2::uuid)
            AND (ls.scan_id IS NOT NULL OR {is_selected})
          ORDER BY r.full_name, r.asset_id
          LIMIT {over_assets}",
        is_selected = selected("$1::uuid"),
        latest = scan_columns("ls", "l_"),
        succeeded = scan_columns("ss", "s_"),
        known = counted(),
        over_assets = MAX_ASSETS.saturating_add(1)
    )))
    .bind(workspace)
    .bind(asset)
    .fetch_all(&mut *c)
    .await?
    .iter()
    .map(assessed_of)
    .collect()
}

/// The findings of each asset's latest succeeded scan, most severe first, one
/// row past the cap: the rows are chosen by their keys alone, then read whole.
///
/// When each was first seen, and in how many scans, is counted in one reading
/// of the history, and the group itself says whether the latest scan has it.
/// Looked for one by one, or joined to what was counted, how many findings
/// there are would multiply with how many scans there were.
// shortcut: that is every finding of every scan of these assets, however long
// ago; past some two million of them, keep it beside the finding at publication.
pub(crate) async fn tracked(
    c: &mut sqlx::PgConnection,
    workspace: &str,
    asset: Option<&str>,
) -> Result<Vec<Tracked>, sqlx::Error> {
    sqlx::query(sqlx::AssertSqlSafe(format!(
        "{scopes}, seen AS MATERIALIZED (
            SELECT s.asset_id, h.finding_id, min(s.finished_at) AS first, count(*) AS scans
              FROM nv_code_scans s JOIN nv_code_scan_findings h ON h.scan_id = s.scan_id LEFT JOIN newest n ON n.scan_id = s.scan_id
             WHERE s.workspace_id = $1::uuid AND s.state = 'succeeded' AND ($2::uuid IS NULL OR s.asset_id = $2::uuid)
             GROUP BY s.asset_id, h.finding_id
            HAVING bool_or(n.scan_id IS NOT NULL)
         ), listed AS MATERIALIZED (
            SELECT f.scan_id, f.finding_id, l.asset_id, l.commit_sha, l.ruleset_digest, l.secret_scheme, r.full_name, seen.first, seen.scans,
                   row_number() OVER (ORDER BY CASE f.severity WHEN 'critical' THEN 0 WHEN 'serious' THEN 1 ELSE 2 END, r.full_name,
                                               f.path NULLS LAST, f.line NULLS LAST, f.finding_id) AS place
              FROM seen
              JOIN latest l ON l.asset_id = seen.asset_id
              JOIN nv_code_scan_findings f ON f.scan_id = l.scan_id AND f.finding_id = seen.finding_id
              JOIN nv_asset_repositories r ON r.asset_id = l.asset_id AND r.workspace_id = $1::uuid
             ORDER BY place
             LIMIT {over}
         )
         SELECT f.finding_id, f.rule_id, f.category, f.severity, f.verdict, f.title, f.why, f.fix, f.path, f.line,
                f.evidence::text AS evidence, {ADVISORY_COLUMNS}, f.engine_version, f.ruleset, g.asset_id::text AS asset_id, g.full_name,
                g.scan_id::text AS scan_id, g.commit_sha,
                to_char(g.first AT TIME ZONE 'UTC', {TIME}) AS first_seen, g.scans AS occurrences,
                CASE WHEN p.scan_id IS NULL THEN 'first_scan'
                     WHEN EXISTS (SELECT 1 FROM nv_code_scan_findings pf WHERE pf.scan_id = p.scan_id AND pf.finding_id = f.finding_id) THEN 'persisting'
                     WHEN f.rule_id = 'SCR-001' AND p.secret_scheme IS DISTINCT FROM g.secret_scheme THEN 'first_reported'
                     WHEN NOT p.lists_waived THEN 'first_reported'
                     WHEN g.scans > 1 THEN 'returned'
                     WHEN p.complete AND p.ruleset_digest = g.ruleset_digest AND {looked}
                          AND (f.rule_id <> 'SCR-001' OR p.secret_scheme IS NOT DISTINCT FROM g.secret_scheme) THEN 'new'
                     ELSE 'first_reported' END AS trend,
                d.disposition, d.reason AS decided_reason,
                to_char(d.expires_at AT TIME ZONE 'UTC', {TIME}) AS expires_text,
                to_char(d.decided_at AT TIME ZONE 'UTC', {TIME}) AS decided_text,
                COALESCE(d.expires_at <= now(), false) AS lapsed
           FROM listed g
           JOIN nv_code_scan_findings f ON f.scan_id = g.scan_id AND f.finding_id = g.finding_id
           LEFT JOIN previous p ON p.asset_id = g.asset_id
           LEFT JOIN decided d ON d.asset_id = g.asset_id AND d.finding_id = g.finding_id
          ORDER BY g.place",
        scopes = scopes(),
        over = MAX_TRACKED.saturating_add(1),
        looked = looked("f.rule_id", "p.limits")
    )))
    .bind(workspace)
    .bind(asset)
    .fetch_all(&mut *c)
    .await?
    .iter()
    .map(tracked_of)
    .collect()
}

/// What an asset's last [`HISTORY`] scans before its latest held that the
/// latest does not, most severe first, one row past the cap: the last scan
/// that held each, the first, and the first since then that read the whole
/// commit under the same rules without it.
///
/// The first is counted in one reading of the history. `COALESCE` keeps the
/// question whether a finding is listed a look into a table in memory: as a
/// join the planner would search the history for each of them. One that is
/// asked for by its id is found however many others there are.
pub(crate) async fn gone(
    c: &mut sqlx::PgConnection,
    workspace: &str,
    asset: Option<&str>,
    finding: Option<&str>,
) -> Result<Vec<Resolved>, sqlx::Error> {
    sqlx::query(sqlx::AssertSqlSafe(format!(
        "{scopes}, recent AS (
            SELECT l.asset_id, l.complete AND l.lists_waived AS latest_whole, l.limits AS latest_limits, b.*
              FROM latest l
             CROSS JOIN LATERAL (
               SELECT s.scan_id, s.finished_at, s.ruleset_digest, {LISTS_WAIVED} AS lists_waived, {LIMITS} AS limits, s.coverage -> 'secrets' ->> 'scheme' AS secret_scheme,
                      COALESCE((s.coverage ->> 'complete')::boolean, false) AS complete,
                      row_number() OVER (ORDER BY s.finished_at DESC, s.scan_id) AS place
                 FROM nv_code_scans s
                WHERE s.workspace_id = $1::uuid AND s.asset_id = l.asset_id AND s.state = 'succeeded'
                ORDER BY s.finished_at DESC, s.scan_id LIMIT {HISTORY} + 1) b
         ), gone AS MATERIALIZED (
            SELECT b.asset_id, pf.finding_id, min(b.place) AS place
              FROM recent b JOIN nv_code_scan_findings pf ON pf.scan_id = b.scan_id AND ($3::text IS NULL OR pf.finding_id = $3)
             GROUP BY b.asset_id, pf.finding_id
            HAVING min(b.place) > 1
         ), listed AS MATERIALIZED (
            SELECT b.asset_id, b.finished_at, b.ruleset_digest, b.secret_scheme, b.latest_whole, b.latest_limits, b.place, r.full_name,
                   f.finding_id, f.rule_id, f.severity, f.title, f.path,
                   CASE f.severity WHEN 'critical' THEN 0 WHEN 'serious' THEN 1 ELSE 2 END AS rank
              FROM gone g
              JOIN recent b ON b.asset_id = g.asset_id AND b.place = g.place
              JOIN nv_code_scan_findings f ON f.scan_id = b.scan_id AND f.finding_id = g.finding_id
              JOIN nv_asset_repositories r ON r.asset_id = g.asset_id AND r.workspace_id = $1::uuid
             ORDER BY rank, r.full_name, f.path NULLS LAST, f.finding_id
             LIMIT {over}
         ), seen AS MATERIALIZED (
            SELECT s.asset_id, h.finding_id, min(s.finished_at) AS first
              FROM nv_code_scans s JOIN nv_code_scan_findings h ON h.scan_id = s.scan_id
             WHERE s.workspace_id = $1::uuid AND s.state = 'succeeded' AND ($2::uuid IS NULL OR s.asset_id = $2::uuid)
               AND COALESCE((s.asset_id, h.finding_id) IN (SELECT g.asset_id, g.finding_id FROM listed g), false)
             GROUP BY s.asset_id, h.finding_id
         ), ended AS MATERIALIZED (
            SELECT g.asset_id, g.finding_id, min(n.finished_at) AS at
              FROM recent n JOIN listed g ON g.asset_id = n.asset_id
             WHERE n.place < g.place AND n.complete AND n.lists_waived AND n.ruleset_digest = g.ruleset_digest AND {looked}
               AND (g.rule_id <> 'SCR-001' OR n.secret_scheme IS NOT DISTINCT FROM g.secret_scheme)
             GROUP BY g.asset_id, g.finding_id
         )
         SELECT g.finding_id, g.rule_id, g.severity, g.title, g.path, g.asset_id::text AS asset_id, g.full_name,
                CASE WHEN ended.at IS NOT NULL THEN 'no_longer_found'
                     WHEN g.latest_whole AND {latest_looked} THEN 'rules_changed'
                     ELSE 'not_seen' END AS state,
                to_char(seen.first AT TIME ZONE 'UTC', {TIME}) AS first_seen,
                to_char(g.finished_at AT TIME ZONE 'UTC', {TIME}) AS last_seen,
                to_char(ended.at AT TIME ZONE 'UTC', {TIME}) AS not_found_at
           FROM listed g JOIN seen ON seen.asset_id = g.asset_id AND seen.finding_id = g.finding_id
           LEFT JOIN ended ON ended.asset_id = g.asset_id AND ended.finding_id = g.finding_id
          ORDER BY g.rank, g.full_name, g.path NULLS LAST, g.finding_id",
        scopes = scopes(),
        over = MAX_RESOLVED.saturating_add(1),
        latest_looked = looked("g.rule_id", "g.latest_limits"),
        looked = looked("g.rule_id", "n.limits")
    )))
    .bind(workspace)
    .bind(asset)
    .bind(finding)
    .fetch_all(&mut *c)
    .await?
    .iter()
    .map(resolved_of)
    .collect()
}

impl AssetStore {
    /// The workspace's findings as they stand: those of each asset's latest
    /// succeeded scan (of one asset when `asset_id` names it), with their
    /// history and disposition, and what the scans before it held that the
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
        // One snapshot: a scan that succeeds meanwhile is in every part or none.
        self.snapshot(Scope::Owner { principal, workspace }, move |c| {
            Box::pin(async move {
                // Planned by their values, and each time, these are read faster: 2,000 findings in 0.29 s, and by one plan in 0.4.
                sqlx::raw_sql(PLANNED_BY_VALUES).execute(&mut *c).await?;
                let mut tracked = tracked(c, &w, a.as_deref()).await?;
                let tracked_truncated = past(&mut tracked, MAX_TRACKED);
                let mut resolved = gone(c, &w, a.as_deref(), None).await?;
                let resolved_truncated = past(&mut resolved, MAX_RESOLVED);
                let assets_scanned: i64 = sqlx::query_scalar(
                    "SELECT count(DISTINCT asset_id) FROM nv_code_scans
                      WHERE workspace_id = $1::uuid AND state = 'succeeded' AND ($2::uuid IS NULL OR asset_id = $2::uuid)",
                )
                .bind(&w)
                .bind(&a)
                .fetch_one(&mut *c)
                .await?;
                let mut assets = assessed(c, &w, a.as_deref()).await?;
                let assets_truncated = past(&mut assets, MAX_ASSETS);
                Ok(Ok(Standing {
                    tracked,
                    resolved,
                    assets_scanned,
                    tracked_truncated,
                    resolved_truncated,
                    assets,
                    assets_truncated,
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
        self.snapshot(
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
                audit_triage(c, [&w, &disposition, &k, &p, &a, &finding]).await?;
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
