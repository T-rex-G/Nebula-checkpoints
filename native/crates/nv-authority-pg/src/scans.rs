//! Code security scans (NX-5, ADR-113): the durable job a worker runs, kept
//! by the asset store under the same role and the same transactions.
//!
//! A principal enqueues a scan after the control plane admitted it; a worker
//! claims it under a lease whose token only the worker sees (the store keeps
//! its digest), renews it, and ends it. Every worker step reads the scan by
//! its lease, then the authority it was admitted under and the requester's
//! membership now, and hands them to the caller's decision, in the same
//! transaction as the write that follows: a revoked authority, a moved epoch,
//! a lapsed membership or a requested cancellation stops the work, and a
//! publication either lands whole with the scan's success or not at all.

use nv_authority::session::Instant;
use serde::Serialize;
use sqlx::Row;
use sqlx::postgres::PgRow;

use crate::StoreError;
use crate::assets::{
    AUTHORITY, AssetStore, Authorised, Outcome, Refused, Scope, audit, authorised,
};

/// What a scan may spend, and how often it may be tried.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Budget {
    pub files: u32,
    pub bytes: u64,
    pub seconds: u32,
    pub attempts: u8,
}

impl Budget {
    pub const DEFAULT: Self = Self {
        files: 5_000,
        bytes: 64 * 1024 * 1024,
        seconds: 600,
        attempts: 3,
    };
}

/// A scan the control plane admitted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Admitted<'a> {
    pub asset_id: &'a str,
    pub authority_id: &'a str,
    pub authority_epoch: u64,
    pub idempotency_key: &'a str,
    pub commit_sha: &'a str,
    pub engine_version: &'a str,
    pub ruleset: &'a str,
    pub budget: Budget,
}

/// A scan as the workspace sees it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ScanView {
    pub scan_id: String,
    pub asset_id: String,
    pub full_name: String,
    pub commit: String,
    pub engine: String,
    pub engine_version: String,
    pub ruleset: String,
    pub state: String,
    pub reason: String,
    pub requested_at: String,
    pub finished_at: Option<String>,
    pub finding_count: Option<i32>,
}

/// A finding as the engine reported it: no source text.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Finding {
    pub finding_id: String,
    pub rule_id: String,
    pub category: String,
    pub severity: String,
    pub verdict: String,
    pub title: String,
    pub why: String,
    pub fix: String,
    pub path: Option<String>,
    pub line: Option<i32>,
}

/// A scan a worker holds: what it needs to do the work, and the lease token,
/// given once.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Claimed {
    pub scan_id: String,
    pub lease_token: String,
    pub commit_sha: String,
    pub budget: Budget,
}

/// A worker's step, held to the lease: the scan, its authority now, and
/// whether its requester is still an active owner.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Step {
    pub scan_id: String,
    pub workspace_id: String,
    pub asset_id: String,
    pub requested_by: String,
    pub authority_id: String,
    pub authority_epoch: u64,
    pub commit_sha: String,
    pub cancel_requested: bool,
    /// Whether the scan has run longer than its budget allows.
    pub out_of_time: bool,
    pub budget: Budget,
    /// The broker's own records of the scan's source.
    pub served: Served,
    /// The Uranus ruleset the claiming worker declared.
    pub ruleset_digest: Option<String>,
    /// The requester's role, when still an active member.
    pub role: Option<String>,
    pub authority: Option<Authorised>,
    pub now: Instant,
}

/// One entry of the commit's tree as the broker recorded it: a blob it may
/// serve, or an entry it never follows, with its kind.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TreeFile {
    pub path: String,
    /// `blob`, `symlink`, `submodule` or `unsupported_entry`.
    pub kind: String,
    pub sha: Option<String>,
    pub size: Option<u64>,
}

/// The commit's tree as recorded for a scan.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Listing {
    pub files: Vec<TreeFile>,
    pub truncated: bool,
}

/// What the broker may do for one blob request, by its own records.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reserve {
    /// Read it; its listed size is counted against the budget.
    Granted,
    /// Larger than one file may be: not read, not counted.
    TooLarge,
}

/// What the broker has recorded of a scan's source, by its own count.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Served {
    pub files: u64,
    pub bytes: u64,
    /// Whether the commit's tree is recorded, and whether GitHub truncated it.
    pub listed: bool,
    pub tree_truncated: bool,
}

/// How a worker's step was judged by the caller.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    Go,
    /// Stop the scan for good, with this reason: `fenced` when the authority
    /// no longer covers it, `cancelled` or `failed` otherwise.
    Stop(Ending, &'static str),
}

/// A scan's terminal state other than success.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ending {
    Failed,
    Cancelled,
    Fenced,
}

impl Ending {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Failed => "failed",
            Self::Cancelled => "cancelled",
            Self::Fenced => "fenced",
        }
    }
}

fn budget_of(row: &PgRow) -> Result<Budget, sqlx::Error> {
    let number = |column: &str| -> Result<i64, sqlx::Error> { row.try_get::<i64, _>(column) };
    let fit =
        |value: i64| u32::try_from(value).map_err(|_| sqlx::Error::Decode("a budget fits".into()));
    Ok(Budget {
        files: fit(number("budget_files")?)?,
        bytes: u64::try_from(number("budget_bytes")?)
            .map_err(|_| sqlx::Error::Decode("a budget fits".into()))?,
        seconds: fit(number("budget_seconds")?)?,
        attempts: u8::try_from(number("max_attempts")?)
            .map_err(|_| sqlx::Error::Decode("a budget fits".into()))?,
    })
}

const VIEW: &str = "SELECT s.scan_id::text, s.asset_id::text, r.full_name, s.commit_sha, s.engine, s.engine_version, s.ruleset, s.state, s.reason,
       to_char(s.requested_at AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS\"Z\"') AS requested_text,
       to_char(s.finished_at AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS\"Z\"') AS finished_text, s.finding_count
  FROM nv_code_scans s JOIN nv_asset_repositories r ON r.asset_id = s.asset_id AND r.workspace_id = s.workspace_id";

fn view(row: &PgRow) -> Result<ScanView, sqlx::Error> {
    Ok(ScanView {
        scan_id: row.try_get("scan_id")?,
        asset_id: row.try_get("asset_id")?,
        full_name: row.try_get("full_name")?,
        commit: row.try_get("commit_sha")?,
        engine: row.try_get("engine")?,
        engine_version: row.try_get("engine_version")?,
        ruleset: row.try_get("ruleset")?,
        state: row.try_get("state")?,
        reason: row.try_get("reason")?,
        requested_at: row.try_get("requested_text")?,
        finished_at: row.try_get("finished_text")?,
        finding_count: row.try_get("finding_count")?,
    })
}

fn digest(token: &str) -> String {
    use sha2::{Digest, Sha256};
    Sha256::digest(token.as_bytes())
        .iter()
        .fold(String::with_capacity(64), |mut out, byte| {
            use std::fmt::Write;
            let _ = write!(out, "{byte:02x}");
            out
        })
}

fn as_i64<T: TryInto<i64>>(value: T) -> Result<i64, sqlx::Error> {
    value
        .try_into()
        .map_err(|_| sqlx::Error::Decode("a value fits PostgreSQL's bigint".into()))
}

impl AssetStore {
    /// Records an admitted scan for an owner, once: the scan an idempotency
    /// key already names (of this asset; another asset's refuses), or the one
    /// already live for the asset, is answered instead. Otherwise `judge`
    /// decides on the asset's authority as it stands in this transaction, so
    /// nothing admitted under an authority that has since moved is queued; two
    /// requests at once with one key record one scan.
    ///
    /// # Errors
    ///
    /// Any [`StoreError`].
    #[allow(clippy::too_many_lines)] // one transaction's steps, kept in order where they are read
    pub async fn enqueue_scan<J>(
        &self,
        principal: &str,
        workspace: &str,
        admitted: &Admitted<'_>,
        judge: J,
        correlation: &str,
    ) -> Outcome<ScanView>
    where
        J: FnOnce(Option<&Authorised>) -> Result<(), &'static str> + Send + 'static,
    {
        let owned = (
            principal.to_owned(),
            workspace.to_owned(),
            admitted.asset_id.to_owned(),
            admitted.authority_id.to_owned(),
            as_i64(admitted.authority_epoch).map_err(|_| StoreError::Configuration)?,
            admitted.idempotency_key.to_owned(),
            admitted.commit_sha.to_owned(),
            admitted.engine_version.to_owned(),
            admitted.ruleset.to_owned(),
            admitted.budget,
            correlation.to_owned(),
        );
        self.transact(Scope::Owner { principal, workspace }, move |c| {
            Box::pin(async move {
                let (p, w, a, authority, epoch, key, commit, version, ruleset, budget, k) = owned;
                let existing = earlier(c, &w, &key, &a).await?;
                let scan = if let Some((scan, asset)) = existing {
                    if asset != a {
                        return Ok(Err(Refused::KeyReused));
                    }
                    scan
                } else {
                    // Held while the scan is recorded: a revocation or fence that
                    // lands meanwhile waits for it, and one before it is read here.
                    let now = match sqlx::query(sqlx::AssertSqlSafe(format!("{AUTHORITY} FOR SHARE OF g, c")))
                        .bind(&w)
                        .bind(&a)
                        .fetch_optional(&mut *c)
                        .await?
                    {
                        Some(found) => Some(authorised(&found)?),
                        None => None,
                    };
                    if let Err(reason) = judge(now.as_ref()) {
                        sqlx::query(
                            "INSERT INTO nv_asset_audit(audit_id, workspace_id, stage, decision, reason, correlation_id, actor_principal_id, authority_id, asset_id)
                             VALUES (gen_random_uuid(), $1::uuid, 'admission', 'deny', $2, $3, $4::uuid, $5::uuid, $6::uuid)",
                        )
                        .bind(&w)
                        .bind(reason)
                        .bind(&k)
                        .bind(&p)
                        .bind(&authority)
                        .bind(&a)
                        .execute(&mut *c)
                        .await?;
                        return Ok(Err(Refused::AuthorityChanged));
                    }
                    let inserted: Option<String> = sqlx::query_scalar(
                        "INSERT INTO nv_code_scans(scan_id, workspace_id, asset_id, authority_id, authority_epoch, requested_by, idempotency_key,
                                                   commit_sha, engine, engine_version, ruleset, state, reason, max_attempts,
                                                   budget_files, budget_bytes, budget_seconds)
                         VALUES (gen_random_uuid(), $1::uuid, $2::uuid, $3::uuid, $4, $5::uuid, $6, $7, 'uranus', $8, $9, 'queued', 'admitted', $10, $11, $12, $13)
                         ON CONFLICT DO NOTHING
                         RETURNING scan_id::text",
                    )
                    .bind(&w)
                    .bind(&a)
                    .bind(&authority)
                    .bind(epoch)
                    .bind(&p)
                    .bind(&key)
                    .bind(&commit)
                    .bind(&version)
                    .bind(&ruleset)
                    .bind(i32::from(budget.attempts))
                    .bind(as_i64(budget.files)?)
                    .bind(as_i64(budget.bytes)?)
                    .bind(as_i64(budget.seconds)?)
                    .fetch_optional(&mut *c)
                    .await?;
                    // A request at the same time with the same key, or for the
                    // same asset, recorded its scan first: that one is the answer.
                    let Some(scan) = inserted else {
                        return match earlier(c, &w, &key, &a).await? {
                            Some((scan, asset)) if asset == a => {
                                let row = sqlx::query(sqlx::AssertSqlSafe(format!("{VIEW} WHERE s.workspace_id = $1::uuid AND s.scan_id = $2::uuid")))
                                    .bind(&w)
                                    .bind(&scan)
                                    .fetch_one(&mut *c)
                                    .await?;
                                Ok(Ok(view(&row)?))
                            }
                            Some(_) => Ok(Err(Refused::KeyReused)),
                            None => Err(sqlx::Error::RowNotFound),
                        };
                    };
                    sqlx::query(
                        "INSERT INTO nv_asset_audit(audit_id, workspace_id, stage, decision, reason, correlation_id, actor_principal_id, authority_id, asset_id, job_id)
                         VALUES (gen_random_uuid(), $1::uuid, 'admission', 'allow', 'admitted', $2, $3::uuid, $4::uuid, $5::uuid, $6::uuid)",
                    )
                    .bind(&w)
                    .bind(&k)
                    .bind(&p)
                    .bind(&authority)
                    .bind(&a)
                    .bind(&scan)
                    .execute(&mut *c)
                    .await?;
                    scan
                };
                let row = sqlx::query(sqlx::AssertSqlSafe(format!("{VIEW} WHERE s.workspace_id = $1::uuid AND s.scan_id = $2::uuid")))
                    .bind(&w)
                    .bind(&scan)
                    .fetch_one(&mut *c)
                    .await?;
                Ok(Ok(view(&row)?))
            })
        })
        .await
    }

    /// The workspace's scans of an asset, newest first (at most fifty).
    ///
    /// # Errors
    ///
    /// Any [`StoreError`].
    pub async fn scans(
        &self,
        principal: &str,
        workspace: &str,
        asset_id: &str,
    ) -> Outcome<Vec<ScanView>> {
        let (w, a) = (workspace.to_owned(), asset_id.to_owned());
        self.transact(Scope::Owner { principal, workspace }, move |c| {
            Box::pin(async move {
                let rows = sqlx::query(sqlx::AssertSqlSafe(format!(
                    "{VIEW} WHERE s.workspace_id = $1::uuid AND s.asset_id = $2::uuid ORDER BY s.requested_at DESC LIMIT 50"
                )))
                .bind(&w)
                .bind(&a)
                .fetch_all(&mut *c)
                .await?;
                Ok(Ok(rows.iter().map(view).collect::<Result<Vec<_>, _>>()?))
            })
        })
        .await
    }

    /// One scan with its findings and coverage.
    ///
    /// # Errors
    ///
    /// Any [`StoreError`].
    pub async fn scan(
        &self,
        principal: &str,
        workspace: &str,
        scan_id: &str,
    ) -> Outcome<(ScanView, Vec<Finding>, Option<serde_json::Value>)> {
        let (w, id) = (workspace.to_owned(), scan_id.to_owned());
        self.transact(Scope::Owner { principal, workspace }, move |c| {
            Box::pin(async move {
                let Some(row) = sqlx::query(sqlx::AssertSqlSafe(format!("{VIEW} WHERE s.workspace_id = $1::uuid AND s.scan_id = $2::uuid")))
                    .bind(&w)
                    .bind(&id)
                    .fetch_optional(&mut *c)
                    .await?
                else {
                    return Ok(Err(Refused::Unknown));
                };
                let scan = view(&row)?;
                // Read as text: sqlx is built without its JSON types (ADR-111 §7).
                let coverage: Option<String> = sqlx::query_scalar("SELECT coverage::text FROM nv_code_scans WHERE scan_id = $1::uuid")
                    .bind(&id)
                    .fetch_one(&mut *c)
                    .await?;
                let coverage = coverage.and_then(|text| serde_json::from_str::<serde_json::Value>(&text).ok());
                let findings = sqlx::query(
                    "SELECT finding_id, rule_id, category, severity, verdict, title, why, fix, path, line FROM nv_code_scan_findings
                      WHERE workspace_id = $1::uuid AND scan_id = $2::uuid
                      ORDER BY CASE severity WHEN 'critical' THEN 0 WHEN 'serious' THEN 1 ELSE 2 END, path NULLS LAST, line NULLS LAST, finding_id",
                )
                .bind(&w)
                .bind(&id)
                .fetch_all(&mut *c)
                .await?
                .iter()
                .map(|row| {
                    Ok(Finding {
                        finding_id: row.try_get("finding_id")?,
                        rule_id: row.try_get("rule_id")?,
                        category: row.try_get("category")?,
                        severity: row.try_get("severity")?,
                        verdict: row.try_get("verdict")?,
                        title: row.try_get("title")?,
                        why: row.try_get("why")?,
                        fix: row.try_get("fix")?,
                        path: row.try_get("path")?,
                        line: row.try_get("line")?,
                    })
                })
                .collect::<Result<Vec<_>, sqlx::Error>>()?;
                Ok(Ok((scan, findings, coverage)))
            })
        })
        .await
    }

    /// Cancels a scan for an owner: a queued scan ends at once; a running one
    /// is asked to stop, and its worker ends it at its next step.
    ///
    /// # Errors
    ///
    /// Any [`StoreError`].
    pub async fn cancel_scan(
        &self,
        principal: &str,
        workspace: &str,
        scan_id: &str,
        correlation: &str,
    ) -> Outcome<String> {
        let (p, w, id, k) = (
            principal.to_owned(),
            workspace.to_owned(),
            scan_id.to_owned(),
            correlation.to_owned(),
        );
        self.transact(
            Scope::Owner {
                principal,
                workspace,
            },
            move |c| {
                Box::pin(async move {
                    let state: Option<String> = sqlx::query_scalar(
                        "UPDATE nv_code_scans
                        SET cancel_requested = true,
                            state = CASE WHEN state = 'queued' THEN 'cancelled' ELSE state END,
                            reason = CASE WHEN state = 'queued' THEN 'cancelled' ELSE reason END,
                            finished_at = CASE WHEN state = 'queued' THEN now() ELSE finished_at END
                      WHERE workspace_id = $1::uuid AND scan_id = $2::uuid
                  RETURNING state",
                    )
                    .bind(&w)
                    .bind(&id)
                    .fetch_optional(&mut *c)
                    .await?;
                    let Some(state) = state else {
                        return Ok(Err(Refused::Unknown));
                    };
                    audit(
                        c,
                        Some(&w),
                        "cancel",
                        "record",
                        "cancel_requested",
                        &k,
                        Some(&p),
                        None,
                        None,
                    )
                    .await?;
                    Ok(Ok(state))
                })
            },
        )
        .await
    }

    /// Gives a worker the oldest scan that is queued, or whose lease lapsed
    /// (its worker is gone) with attempts left; a lapsed scan without them
    /// fails. `None` when there is nothing to do.
    ///
    /// # Errors
    ///
    /// Any [`StoreError`].
    pub async fn claim_scan(
        &self,
        worker: &str,
        lease_token: &str,
        lease_seconds: u32,
        ruleset_digest: &str,
    ) -> Result<Option<Claimed>, StoreError> {
        let (worker, token, ruleset) = (
            worker.to_owned(),
            lease_token.to_owned(),
            ruleset_digest.to_owned(),
        );
        self.transact(Scope::System, move |c| {
            Box::pin(async move {
                sqlx::query(
                    "UPDATE nv_code_scans SET state = 'failed', reason = 'attempts_spent', finished_at = now(),
                            lease_owner = NULL, lease_digest = NULL, lease_expires_at = NULL
                      WHERE state = 'running' AND lease_expires_at < now() AND attempts >= max_attempts",
                )
                .execute(&mut *c)
                .await?;
                sqlx::query(
                    "UPDATE nv_code_scans SET state = 'cancelled', reason = 'cancelled', finished_at = now(),
                            lease_owner = NULL, lease_digest = NULL, lease_expires_at = NULL
                      WHERE state IN ('queued', 'running') AND cancel_requested AND (state = 'queued' OR lease_expires_at < now())",
                )
                .execute(&mut *c)
                .await?;
                let row = sqlx::query(
                    "UPDATE nv_code_scans s
                        SET state = 'running', reason = 'running', attempts = s.attempts + 1, lease_owner = $1, lease_digest = $2,
                            lease_expires_at = now() + make_interval(secs => $3), started_at = COALESCE(s.started_at, now()),
                            ruleset_digest = $4
                      WHERE s.scan_id = (SELECT scan_id FROM nv_code_scans
                                          WHERE state = 'queued' OR (state = 'running' AND lease_expires_at < now())
                                          ORDER BY requested_at FOR UPDATE SKIP LOCKED LIMIT 1)
                  RETURNING s.scan_id::text, s.commit_sha, s.budget_files::int8, s.budget_bytes, s.budget_seconds::int8, s.max_attempts::int8",
                )
                .bind(&worker)
                .bind(digest(&token))
                .bind(f64::from(lease_seconds.clamp(5, 300)))
                .bind(&ruleset)
                .fetch_optional(&mut *c)
                .await?;
                let Some(row) = row else {
                    return Ok(Ok(None));
                };
                Ok(Ok(Some(Claimed {
                    scan_id: row.try_get("scan_id")?,
                    lease_token: token.clone(),
                    commit_sha: row.try_get("commit_sha")?,
                    budget: budget_of(&row)?,
                })))
            })
        })
        .await?
        .map_err(|_| StoreError::Unavailable)
    }

    /// A worker's step: the scan held to its lease, judged by `judge` with its
    /// authority and its requester's membership read now, then renewed or
    /// ended in the same transaction. A lease that is not this scan's live
    /// one refuses (`Unknown`).
    ///
    /// # Errors
    ///
    /// Any [`StoreError`].
    pub async fn step<J>(
        &self,
        scan_id: &str,
        lease_token: &str,
        renew_seconds: u32,
        judge: J,
        correlation: &str,
    ) -> Outcome<(Step, Verdict)>
    where
        J: FnOnce(&Step) -> Verdict + Send + 'static,
    {
        let (id, lease, k) = (
            scan_id.to_owned(),
            digest(lease_token),
            correlation.to_owned(),
        );
        self.transact(Scope::System, move |c| {
            Box::pin(async move {
                let Some(step) = held(c, &id, &lease).await? else {
                    return Ok(Err(Refused::Unknown));
                };
                let verdict = judge(&step);
                match verdict {
                    Verdict::Go => {
                        sqlx::query("UPDATE nv_code_scans SET lease_expires_at = now() + make_interval(secs => $2) WHERE scan_id = $1::uuid")
                            .bind(&id)
                            .bind(f64::from(renew_seconds.clamp(5, 300)))
                            .execute(&mut *c)
                            .await?;
                    }
                    Verdict::Stop(ending, reason) => {
                        end(c, &id, ending, reason).await?;
                        audit_step(c, &step, "deny", reason, &k).await?;
                    }
                }
                Ok(Ok((step, verdict)))
            })
        })
        .await
    }

    /// A worker's last step: the findings and coverage land with the scan's
    /// success only if `judge` lets them, in one transaction; otherwise the
    /// scan ends as `judge` says and nothing is published.
    ///
    /// # Errors
    ///
    /// Any [`StoreError`].
    #[allow(clippy::too_many_arguments)]
    pub async fn publish_scan<J>(
        &self,
        scan_id: &str,
        lease_token: &str,
        ruleset_digest: &str,
        findings: Vec<Finding>,
        coverage: serde_json::Value,
        judge: J,
        correlation: &str,
    ) -> Outcome<Verdict>
    where
        J: FnOnce(&Step) -> Verdict + Send + 'static,
    {
        let (id, lease, k, declared) = (
            scan_id.to_owned(),
            digest(lease_token),
            correlation.to_owned(),
            ruleset_digest.to_owned(),
        );
        self.transact(Scope::System, move |c| {
            Box::pin(async move {
                let Some(step) = held(c, &id, &lease).await? else {
                    return Ok(Err(Refused::Unknown));
                };
                let verdict = judge(&step);
                if let Verdict::Stop(ending, reason) = verdict {
                    end(c, &id, ending, reason).await?;
                    audit_step(c, &step, "deny", reason, &k).await?;
                    return Ok(Ok(verdict));
                }
                let mut coverage = coverage;
                if let Some(reason) = contradiction(c, &step, &declared, &findings, &mut coverage).await? {
                    end(c, &id, Ending::Failed, "publication_invalid").await?;
                    audit_step(c, &step, "deny", reason, &k).await?;
                    return Ok(Ok(Verdict::Stop(Ending::Failed, "publication_invalid")));
                }
                let version: String = sqlx::query_scalar("SELECT engine_version FROM nv_code_scans WHERE scan_id = $1::uuid")
                    .bind(&id)
                    .fetch_one(&mut *c)
                    .await?;
                let ruleset = declared;
                for finding in &findings {
                    sqlx::query(
                        "INSERT INTO nv_code_scan_findings(scan_id, workspace_id, finding_id, asset_id, commit_sha, engine_version, ruleset,
                                                           rule_id, category, severity, verdict, title, why, fix, path, line)
                         VALUES ($1::uuid, $2::uuid, $3, $4::uuid, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16)
                         ON CONFLICT (scan_id, finding_id) DO NOTHING",
                    )
                    .bind(&id)
                    .bind(&step.workspace_id)
                    .bind(&finding.finding_id)
                    .bind(&step.asset_id)
                    .bind(&step.commit_sha)
                    .bind(&version)
                    .bind(&ruleset)
                    .bind(&finding.rule_id)
                    .bind(&finding.category)
                    .bind(&finding.severity)
                    .bind(&finding.verdict)
                    .bind(&finding.title)
                    .bind(&finding.why)
                    .bind(&finding.fix)
                    .bind(&finding.path)
                    .bind(finding.line)
                    .execute(&mut *c)
                    .await?;
                }
                let count: i64 = sqlx::query_scalar("SELECT count(*) FROM nv_code_scan_findings WHERE scan_id = $1::uuid")
                    .bind(&id)
                    .fetch_one(&mut *c)
                    .await?;
                sqlx::query(
                    "UPDATE nv_code_scans SET state = 'succeeded', reason = 'published', finished_at = now(), coverage = $2::jsonb,
                            finding_count = $3, lease_owner = NULL, lease_digest = NULL, lease_expires_at = NULL
                      WHERE scan_id = $1::uuid",
                )
                .bind(&id)
                .bind(coverage.to_string())
                .bind(i32::try_from(count).unwrap_or(i32::MAX))
                .execute(&mut *c)
                .await?;
                audit_step(c, &step, "allow", "published", &k).await?;
                Ok(Ok(Verdict::Go))
            })
        })
        .await
    }
}

/// The scan an idempotency key names in the workspace, or else the one live
/// for the asset: its id and its asset.
async fn earlier(
    c: &mut sqlx::PgConnection,
    workspace: &str,
    key: &str,
    asset: &str,
) -> Result<Option<(String, String)>, sqlx::Error> {
    sqlx::query_as(
        "SELECT scan_id::text, asset_id::text FROM nv_code_scans
          WHERE workspace_id = $1::uuid AND (idempotency_key = $2 OR (asset_id = $3::uuid AND state IN ('queued', 'running')))
          ORDER BY (idempotency_key = $2) DESC, requested_at DESC LIMIT 1",
    )
    .bind(workspace)
    .bind(key)
    .bind(asset)
    .fetch_optional(&mut *c)
    .await
}

/// What in a publication the broker's own records contradict, if anything:
/// another ruleset than the claim declared, a path the commit's tree does not
/// hold, more files read than paths served, a coverage said complete over a
/// truncated tree, entries not followed or a file withheld as too large.
/// The broker's numbers are written into the coverage it keeps.
async fn contradiction(
    c: &mut sqlx::PgConnection,
    step: &Step,
    declared: &str,
    findings: &[Finding],
    coverage: &mut serde_json::Value,
) -> Result<Option<&'static str>, sqlx::Error> {
    if !step.served.listed {
        return Ok(Some("tree_not_listed"));
    }
    if step.ruleset_digest.as_deref() != Some(declared) {
        return Ok(Some("ruleset_mismatch"));
    }
    let paths: Vec<String> = findings
        .iter()
        .filter_map(|finding| finding.path.clone())
        .collect();
    let outside: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM unnest($2::text[]) AS named(path)
          WHERE NOT EXISTS (SELECT 1 FROM nv_code_scan_files f WHERE f.scan_id = $1::uuid AND f.kind = 'blob' AND f.path = named.path)",
    )
    .bind(&step.scan_id)
    .bind(&paths)
    .fetch_one(&mut *c)
    .await?;
    if outside > 0 {
        return Ok(Some("finding_outside_tree"));
    }
    // Paths, not blob ids: two paths with the same content are two files read
    // for one served.
    let (blobs, others, served_paths, withheld): (i64, i64, i64, i64) = sqlx::query_as(
        "SELECT count(*) FILTER (WHERE kind = 'blob'), count(*) FILTER (WHERE kind <> 'blob'),
                count(*) FILTER (WHERE kind = 'blob' AND served), count(*) FILTER (WHERE kind = 'blob' AND withheld)
           FROM nv_code_scan_files WHERE scan_id = $1::uuid",
    )
    .bind(&step.scan_id)
    .fetch_one(&mut *c)
    .await?;
    let said = |key: &str| coverage.get(key).cloned();
    let read = said("read")
        .and_then(|value| value.as_u64())
        .unwrap_or(u64::MAX);
    if read > u64::try_from(served_paths).unwrap_or(0) {
        return Ok(Some("coverage_exceeds_served"));
    }
    if said("treeTruncated").and_then(|value| value.as_bool()) != Some(step.served.tree_truncated) {
        return Ok(Some("coverage_truncation_mismatch"));
    }
    let whole = said("complete").and_then(|value| value.as_bool()) == Some(true);
    if whole && (step.served.tree_truncated || others > 0 || withheld > 0) {
        return Ok(Some("coverage_overstated"));
    }
    if let Some(fields) = coverage.as_object_mut() {
        fields.insert(
            "broker".to_owned(),
            serde_json::json!({
                "filesListed": blobs,
                "entriesNotFollowed": others,
                "filesServed": served_paths,
                "bytesServed": step.served.bytes,
                "treeTruncated": step.served.tree_truncated,
                "rulesetDigest": declared,
            }),
        );
    }
    Ok(None)
}

/// The scan the lease holds, with its authority and its requester's standing now.
async fn held(
    c: &mut sqlx::PgConnection,
    scan_id: &str,
    lease: &str,
) -> Result<Option<Step>, sqlx::Error> {
    let Some(row) = sqlx::query(
        "SELECT scan_id::text, workspace_id::text, asset_id::text, requested_by::text, authority_id::text, authority_epoch, commit_sha,
                cancel_requested, budget_files::int8, budget_bytes, budget_seconds::int8, max_attempts::int8,
                files_served::int8, bytes_served, listed_at IS NOT NULL AS listed, COALESCE(tree_truncated, false) AS tree_truncated,
                ruleset_digest,
                now() > started_at + make_interval(secs => budget_seconds) AS out_of_time,
                (extract(epoch FROM now()) * 1000000)::int8 AS now_micros
           FROM nv_code_scans
          WHERE scan_id = $1::uuid AND state = 'running' AND lease_digest = $2 AND lease_expires_at > now()
          FOR UPDATE",
    )
    .bind(scan_id)
    .bind(lease)
    .fetch_optional(&mut *c)
    .await?
    else {
        return Ok(None);
    };
    let workspace: String = row.try_get("workspace_id")?;
    let asset: String = row.try_get("asset_id")?;
    let requester: String = row.try_get("requested_by")?;
    // The membership tables' own row security reads the request principal.
    sqlx::query("SELECT set_config('nv.request_principal', $1, true)")
        .bind(&requester)
        .execute(&mut *c)
        .await?;
    let role: Option<String> = sqlx::query_scalar(
        "SELECT m.role FROM nv_account_workspace_members m JOIN nv_identity_principals p ON p.principal_id = m.principal_id
          WHERE m.workspace_id = $1::uuid AND m.principal_id = $2::uuid AND p.status = 'active'",
    )
    .bind(&workspace)
    .bind(&requester)
    .fetch_optional(&mut *c)
    .await?;
    let authority = match sqlx::query(AUTHORITY)
        .bind(&workspace)
        .bind(&asset)
        .fetch_optional(&mut *c)
        .await?
    {
        Some(found) => Some(authorised(&found)?),
        None => None,
    };
    let epoch: i64 = row.try_get("authority_epoch")?;
    Ok(Some(Step {
        scan_id: row.try_get("scan_id")?,
        workspace_id: workspace,
        asset_id: asset,
        requested_by: requester,
        authority_id: row.try_get("authority_id")?,
        authority_epoch: u64::try_from(epoch)
            .map_err(|_| sqlx::Error::Decode("an epoch".into()))?,
        commit_sha: row.try_get("commit_sha")?,
        cancel_requested: row.try_get("cancel_requested")?,
        out_of_time: row
            .try_get::<Option<bool>, _>("out_of_time")?
            .unwrap_or(false),
        budget: budget_of(&row)?,
        served: Served {
            files: u64::try_from(row.try_get::<i64, _>("files_served")?)
                .map_err(|_| sqlx::Error::Decode("a count".into()))?,
            bytes: u64::try_from(row.try_get::<i64, _>("bytes_served")?)
                .map_err(|_| sqlx::Error::Decode("a count".into()))?,
            listed: row.try_get("listed")?,
            tree_truncated: row.try_get("tree_truncated")?,
        },
        ruleset_digest: row.try_get("ruleset_digest")?,
        role,
        authority,
        now: Instant::from_micros(row.try_get("now_micros")?),
    }))
}

async fn end(
    c: &mut sqlx::PgConnection,
    scan_id: &str,
    ending: Ending,
    reason: &str,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "UPDATE nv_code_scans SET state = $2, reason = $3, finished_at = now(), lease_owner = NULL, lease_digest = NULL, lease_expires_at = NULL
          WHERE scan_id = $1::uuid",
    )
    .bind(scan_id)
    .bind(ending.as_str())
    .bind(reason)
    .execute(&mut *c)
    .await?;
    Ok(())
}

async fn audit_step(
    c: &mut sqlx::PgConnection,
    step: &Step,
    decision: &str,
    reason: &str,
    correlation: &str,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO nv_asset_audit(audit_id, workspace_id, stage, decision, reason, correlation_id, authority_id, asset_id, job_id)
         VALUES (gen_random_uuid(), $1::uuid, 'scan', $2, $3, $4, $5::uuid, $6::uuid, $7::uuid)",
    )
    .bind(&step.workspace_id)
    .bind(decision)
    .bind(reason)
    .bind(correlation)
    .bind(&step.authority_id)
    .bind(&step.asset_id)
    .bind(&step.scan_id)
    .execute(&mut *c)
    .await?;
    Ok(())
}

/// The broker's records of a scan's source.
impl AssetStore {
    /// The commit's tree for a worker's step, judged first: recorded from
    /// `found` the first time (the caller read it from GitHub), then always
    /// answered from the record, so every read of the scan sees one tree.
    /// `None` when the tree is not recorded yet and `found` is not given.
    ///
    /// # Errors
    ///
    /// Any [`StoreError`].
    pub async fn record_tree<J>(
        &self,
        scan_id: &str,
        lease_token: &str,
        renew_seconds: u32,
        found: Option<Listing>,
        judge: J,
        correlation: &str,
    ) -> Outcome<(Step, Verdict, Option<Listing>)>
    where
        J: FnOnce(&Step) -> Verdict + Send + 'static,
    {
        let (id, lease, k) = (
            scan_id.to_owned(),
            digest(lease_token),
            correlation.to_owned(),
        );
        self.transact(Scope::System, move |c| {
            Box::pin(async move {
                let Some(step) = held(c, &id, &lease).await? else {
                    return Ok(Err(Refused::Unknown));
                };
                let verdict = judge(&step);
                if let Verdict::Stop(ending, reason) = verdict {
                    end(c, &id, ending, reason).await?;
                    audit_step(c, &step, "deny", reason, &k).await?;
                    return Ok(Ok((step, verdict, None)));
                }
                renew(c, &id, renew_seconds).await?;
                if !step.served.listed {
                    let Some(found) = found else {
                        return Ok(Ok((step, verdict, None)));
                    };
                    let paths: Vec<String> = found.files.iter().map(|file| file.path.clone()).collect();
                    let kinds: Vec<String> = found.files.iter().map(|file| file.kind.clone()).collect();
                    let shas: Vec<Option<String>> = found.files.iter().map(|file| file.sha.clone()).collect();
                    let sizes = found
                        .files
                        .iter()
                        .map(|file| file.size.map(as_i64).transpose())
                        .collect::<Result<Vec<Option<i64>>, _>>()?;
                    sqlx::query(
                        "INSERT INTO nv_code_scan_files(scan_id, workspace_id, path, kind, blob_sha, size)
                         SELECT $1::uuid, $2::uuid, listed.path, listed.kind, listed.sha, listed.size
                           FROM unnest($3::text[], $4::text[], $5::text[], $6::int8[]) AS listed(path, kind, sha, size)
                         ON CONFLICT (scan_id, path) DO NOTHING",
                    )
                    .bind(&id)
                    .bind(&step.workspace_id)
                    .bind(&paths)
                    .bind(&kinds)
                    .bind(&shas)
                    .bind(&sizes)
                    .execute(&mut *c)
                    .await?;
                    sqlx::query("UPDATE nv_code_scans SET listed_at = now(), tree_truncated = $2 WHERE scan_id = $1::uuid AND listed_at IS NULL")
                        .bind(&id)
                        .bind(found.truncated)
                        .execute(&mut *c)
                        .await?;
                    audit_step(c, &step, "record", "tree_listed", &k).await?;
                }
                let rows = sqlx::query("SELECT path, kind, blob_sha, size FROM nv_code_scan_files WHERE scan_id = $1::uuid ORDER BY path")
                    .bind(&id)
                    .fetch_all(&mut *c)
                    .await?;
                let mut files = Vec::with_capacity(rows.len());
                for row in &rows {
                    files.push(TreeFile {
                        path: row.try_get("path")?,
                        kind: row.try_get("kind")?,
                        sha: row.try_get("blob_sha")?,
                        size: row
                            .try_get::<Option<i64>, _>("size")?
                            .map(u64::try_from)
                            .transpose()
                            .map_err(|_| sqlx::Error::Decode("a size".into()))?,
                    });
                }
                let truncated: bool = sqlx::query_scalar("SELECT COALESCE(tree_truncated, false) FROM nv_code_scans WHERE scan_id = $1::uuid")
                    .bind(&id)
                    .fetch_one(&mut *c)
                    .await?;
                Ok(Ok((step, verdict, Some(Listing { files, truncated }))))
            })
        })
        .await
    }

    /// A blob for a worker's step, judged first: only one the recorded tree
    /// lists, and only within the scan's budget, counted by its listed size
    /// before it is read. A blob outside the tree, or past the budget, ends
    /// the scan.
    ///
    /// # Errors
    ///
    /// Any [`StoreError`].
    #[allow(clippy::too_many_arguments)]
    pub async fn reserve_blob<J>(
        &self,
        scan_id: &str,
        lease_token: &str,
        renew_seconds: u32,
        blob_sha: &str,
        file_limit: u64,
        judge: J,
        correlation: &str,
    ) -> Outcome<(Step, Verdict, Option<Reserve>)>
    where
        J: FnOnce(&Step) -> Verdict + Send + 'static,
    {
        let (id, lease, k, sha) = (
            scan_id.to_owned(),
            digest(lease_token),
            correlation.to_owned(),
            blob_sha.to_owned(),
        );
        self.transact(Scope::System, move |c| {
            Box::pin(async move {
                let Some(step) = held(c, &id, &lease).await? else {
                    return Ok(Err(Refused::Unknown));
                };
                let mut verdict = judge(&step);
                if verdict == Verdict::Go {
                    let file: Option<(i64, bool)> = sqlx::query_as(
                        "SELECT size, served FROM nv_code_scan_files WHERE scan_id = $1::uuid AND kind = 'blob' AND blob_sha = $2 LIMIT 1",
                    )
                    .bind(&id)
                    .bind(&sha)
                    .fetch_optional(&mut *c)
                    .await?;
                    let Some((size, served)) = file else {
                        verdict = Verdict::Stop(Ending::Failed, "outside_tree");
                        end(c, &id, Ending::Failed, "outside_tree").await?;
                        audit_step(c, &step, "deny", "outside_tree", &k).await?;
                        return Ok(Ok((step, verdict, None)));
                    };
                    let size = u64::try_from(size).map_err(|_| sqlx::Error::Decode("a size".into()))?;
                    renew(c, &id, renew_seconds).await?;
                    if size > file_limit {
                        sqlx::query("UPDATE nv_code_scan_files SET withheld = true WHERE scan_id = $1::uuid AND kind = 'blob' AND blob_sha = $2")
                            .bind(&id)
                            .bind(&sha)
                            .execute(&mut *c)
                            .await?;
                        return Ok(Ok((step, verdict, Some(Reserve::TooLarge))));
                    }
                    let files = step.served.files.saturating_add(u64::from(!served));
                    let bytes = step.served.bytes.saturating_add(size);
                    if files > u64::from(step.budget.files) || bytes > step.budget.bytes {
                        verdict = Verdict::Stop(Ending::Failed, "budget_exceeded");
                        end(c, &id, Ending::Failed, "budget_exceeded").await?;
                        audit_step(c, &step, "deny", "budget_exceeded", &k).await?;
                        return Ok(Ok((step, verdict, None)));
                    }
                    sqlx::query("UPDATE nv_code_scan_files SET served = true WHERE scan_id = $1::uuid AND kind = 'blob' AND blob_sha = $2")
                        .bind(&id)
                        .bind(&sha)
                        .execute(&mut *c)
                        .await?;
                    sqlx::query("UPDATE nv_code_scans SET files_served = $2, bytes_served = $3 WHERE scan_id = $1::uuid")
                        .bind(&id)
                        .bind(as_i64(files)?)
                        .bind(as_i64(bytes)?)
                        .execute(&mut *c)
                        .await?;
                    return Ok(Ok((step, verdict, Some(Reserve::Granted))));
                }
                if let Verdict::Stop(ending, reason) = verdict {
                    end(c, &id, ending, reason).await?;
                    audit_step(c, &step, "deny", reason, &k).await?;
                }
                Ok(Ok((step, verdict, None)))
            })
        })
        .await
    }
}

async fn renew(c: &mut sqlx::PgConnection, scan_id: &str, seconds: u32) -> Result<(), sqlx::Error> {
    sqlx::query("UPDATE nv_code_scans SET lease_expires_at = now() + make_interval(secs => $2) WHERE scan_id = $1::uuid")
        .bind(scan_id)
        .bind(f64::from(seconds.clamp(5, 300)))
        .execute(&mut *c)
        .await?;
    Ok(())
}

/// Ends a scan a worker gave up on (its own failure, a cancellation it saw).
impl AssetStore {
    /// # Errors
    ///
    /// Any [`StoreError`].
    pub async fn end_scan(
        &self,
        scan_id: &str,
        lease_token: &str,
        ending: Ending,
        reason: &'static str,
        correlation: &str,
    ) -> Outcome<()> {
        let (id, lease, k) = (
            scan_id.to_owned(),
            digest(lease_token),
            correlation.to_owned(),
        );
        self.transact(Scope::System, move |c| {
            Box::pin(async move {
                let Some(step) = held(c, &id, &lease).await? else {
                    return Ok(Err(Refused::Unknown));
                };
                end(c, &id, ending, reason).await?;
                audit_step(c, &step, "record", reason, &k).await?;
                Ok(Ok(()))
            })
        })
        .await
    }
}
