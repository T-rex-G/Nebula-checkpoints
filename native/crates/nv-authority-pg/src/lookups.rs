//! A scan's dependency lookups (NX-6, migration 044, ADR-114 §2-§5).
//!
//! The worker names package identifiers; the plane asks a third party about
//! them only if the asset's owner consented to that source, charges every
//! question to the scan before it is asked (never refunded), and keeps each
//! definite answer per workspace with its provenance while it is fresh. Here
//! are the two halves around the outbound request: the charge, judged under
//! the lease in one transaction, and the record of how it ended.

use crate::assets::{AssetStore, Outcome, Refused, Scope};
use crate::dependencies::advisories_of;
use crate::scans::{Step, Verdict, audit_step, digest, end, held, renew};

/// How many stale answers keeping one answer evicts: more than it adds, so
/// the cache holds little beyond its fresh answers.
pub const EVICTED: i64 = 100;

/// How old a charge still `asking` is before it is ended `unavailable`:
/// longer than the plane lets any request run, so no charge whose request
/// may still answer is ended under it.
pub const STRANDED_SECONDS: u32 = 60;

/// One question, as the plane built it from the worker's identifiers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Question {
    /// 044's kind: `osv_query`, `osv_record`, `licence`, `epss`, `kev`, `registry`.
    pub kind: &'static str,
    /// 044's source: `osv`, `deps_dev`, `epss`, `kev`, `registry`.
    pub source: &'static str,
    /// The SHA-256 of what the plane will send, never the names in it.
    pub request_key: String,
    /// What is asked about: package versions, names, advisory ids or CVEs.
    pub subjects: Vec<String>,
    /// How many questions of this kind the scan may ask.
    pub quota: u32,
    /// Advisory ids and CVEs must be ones the scan's own OSV answers named.
    pub named_only: bool,
}

/// A definite answer the workspace's cache holds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Cached {
    pub http_status: u16,
    pub body: String,
    pub body_sha256: String,
    /// RFC 3339, UTC.
    pub fetched_at: String,
}

/// What became of a question.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Asked {
    /// Charged as this lookup; answered from the cache when it holds a fresh answer.
    Charged(String, Option<Cached>),
    /// The owner did not consent to this source for the asset: nothing charged or asked.
    NotAsked,
    /// The scan spent its quota for this kind: nothing asked.
    QuotaExhausted,
    /// Refused for this reason; nothing charged.
    Refused(&'static str),
    /// The step was judged and the scan ended, for this reason.
    Stopped(&'static str),
}

/// How a charged question ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Answer {
    /// `checked`, `unknown`, `unavailable` or `rate_limited`.
    pub status: &'static str,
    pub from_cache: bool,
    pub http_status: Option<u16>,
    /// Kept in the cache only for a definite answer (`checked`, `unknown`) not from it.
    pub body: Option<String>,
    pub body_sha256: Option<String>,
    pub fetched_at: Option<String>,
    pub ttl_seconds: u32,
    /// Subjects the answer left incomplete.
    pub incomplete: Vec<String>,
    /// Advisory ids and aliases the answer named.
    pub answered: Vec<String>,
}

impl AssetStore {
    /// Charges `question` to the scan the lease holds, only if `judge` lets
    /// the step go, the asset's latest consent names the source, every
    /// advisory id or CVE (when `named_only`) is one the scan's own OSV
    /// answers named, and the quota has room; then reads the workspace's
    /// cache. All in one transaction.
    ///
    /// # Errors
    ///
    /// Any [`crate::StoreError`].
    pub async fn ask_lookup<J>(
        &self,
        scan_id: &str,
        lease_token: &str,
        renew_seconds: u32,
        question: Question,
        judge: J,
        correlation: &str,
    ) -> Outcome<Asked>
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
                if let Verdict::Stop(ending, reason) = judge(&step) {
                    end(c, &id, ending, reason, &k).await?;
                    audit_step(c, &step, "deny", reason, &k).await?;
                    return Ok(Ok(Asked::Stopped(reason)));
                }
                renew(c, &id, renew_seconds).await?;
                let consented: Option<bool> = sqlx::query_scalar(
                    "SELECT CASE WHEN $3 = 'registry' THEN registry ELSE $3 = ANY(sources) END
                       FROM nv_asset_dependency_consents
                      WHERE workspace_id = $1::uuid AND asset_id = $2::uuid
                      ORDER BY decided_at DESC, consent_id DESC LIMIT 1",
                )
                .bind(&step.workspace_id)
                .bind(&step.asset_id)
                .bind(question.source)
                .fetch_optional(&mut *c)
                .await?;
                if consented != Some(true) {
                    return Ok(Ok(Asked::NotAsked));
                }
                if question.named_only {
                    let unnamed: i64 = sqlx::query_scalar(
                        "SELECT count(*) FROM unnest($2::text[]) AS s(subject)
                          WHERE NOT EXISTS (SELECT 1 FROM nv_code_scan_lookups
                                             WHERE scan_id = $1::uuid AND source = 'osv' AND status = 'checked'
                                               AND s.subject = ANY(answered))",
                    )
                    .bind(&id)
                    .bind(&question.subjects)
                    .fetch_one(&mut *c)
                    .await?;
                    if unnamed > 0 {
                        // An identifier the plane's own answers never named.
                        audit_step(c, &step, "deny", "lookup_unnamed", &k).await?;
                        return Ok(Ok(Asked::Refused("lookup_unnamed")));
                    }
                }
                let spent: i64 = sqlx::query_scalar(
                    "SELECT count(*) FROM nv_code_scan_lookups WHERE scan_id = $1::uuid AND kind = $2",
                )
                .bind(&id)
                .bind(question.kind)
                .fetch_one(&mut *c)
                .await?;
                if spent >= i64::from(question.quota) {
                    return Ok(Ok(Asked::QuotaExhausted));
                }
                // The attempt that asks: the scan's row is held, so its count is this attempt's.
                let lookup: String = sqlx::query_scalar(
                    "INSERT INTO nv_code_scan_lookups(lookup_id, scan_id, workspace_id, kind, source, request_key, subjects, status, attempt)
                     SELECT gen_random_uuid(), $1::uuid, $2::uuid, $3, $4, $5, $6, 'asking', attempts
                       FROM nv_code_scans WHERE scan_id = $1::uuid
                     RETURNING lookup_id::text",
                )
                .bind(&id)
                .bind(&step.workspace_id)
                .bind(question.kind)
                .bind(question.source)
                .bind(&question.request_key)
                .bind(&question.subjects)
                .fetch_one(&mut *c)
                .await?;
                let cached: Option<(i32, String, String, String)> = sqlx::query_as(
                    "SELECT http_status, body, body_sha256,
                            to_char(fetched_at AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS.US\"Z\"')
                       FROM nv_dependency_lookup_cache
                      WHERE workspace_id = $1::uuid AND source = $2 AND request_key = $3 AND expires_at > now()",
                )
                .bind(&step.workspace_id)
                .bind(question.source)
                .bind(&question.request_key)
                .fetch_optional(&mut *c)
                .await?;
                let cached = cached.map(|(status, body, body_sha256, fetched_at)| Cached {
                    http_status: u16::try_from(status).unwrap_or(0),
                    body,
                    body_sha256,
                    fetched_at,
                });
                Ok(Ok(Asked::Charged(lookup, cached)))
            })
        })
        .await
    }

    /// Records how the charged `lookup` ended, once, with the advisory ids an
    /// OSV batch answer named per subject, so the scan's answer does not
    /// change with the cache. A definite answer the source gave (not the
    /// cache) is kept for the workspace until its TTL, and up to [`EVICTED`]
    /// of the workspace's stale answers from that source go. Without an HTTP
    /// answer there is no time the source answered at.
    ///
    /// # Errors
    ///
    /// Any [`crate::StoreError`].
    pub async fn record_lookup(&self, lookup_id: &str, answer: Answer) -> Outcome<()> {
        let id = lookup_id.to_owned();
        let advisories = answer
            .body
            .as_deref()
            .and_then(advisories_of)
            .and_then(|ids| serde_json::to_string(&ids).ok());
        self.transact(Scope::System, move |c| {
            Box::pin(async move {
                let source: Option<(String, String, String)> = sqlx::query_as(
                    "UPDATE nv_code_scan_lookups
                        SET status = $2, from_cache = $3, http_status = $4, body_sha256 = $5,
                            fetched_at = CASE WHEN $4::integer IS NULL THEN NULL
                                              ELSE COALESCE($6::timestamptz, clock_timestamp()) END,
                            incomplete = $7, answered = $8,
                            advisories = CASE WHEN kind = 'osv_query' AND $2 = 'checked'
                                               AND jsonb_array_length($9::jsonb) = cardinality(subjects)
                                              THEN $9::jsonb END
                      WHERE lookup_id = $1::uuid AND status = 'asking'
                      RETURNING workspace_id::text, source, request_key",
                )
                .bind(&id)
                .bind(answer.status)
                .bind(answer.from_cache)
                .bind(answer.http_status.map(i32::from))
                .bind(&answer.body_sha256)
                .bind(&answer.fetched_at)
                .bind(&answer.incomplete)
                .bind(&answer.answered)
                .bind(&advisories)
                .fetch_optional(&mut *c)
                .await?;
                let Some((workspace, source, key)) = source else {
                    return Ok(Err(Refused::Unknown));
                };
                let definite = matches!(answer.status, "checked" | "unknown");
                if let (true, false, Some(body), Some(sha), Some(status)) = (
                    definite,
                    answer.from_cache,
                    answer.body,
                    answer.body_sha256,
                    answer.http_status,
                ) {
                    sqlx::query(
                        // Staleness checked again outside the subquery: a row a
                        // concurrent answer just refreshed is not evicted.
                        "DELETE FROM nv_dependency_lookup_cache
                          WHERE workspace_id = $1::uuid AND source = $2 AND expires_at <= now()
                            AND request_key IN (SELECT request_key FROM nv_dependency_lookup_cache
                                                 WHERE workspace_id = $1::uuid AND source = $2 AND expires_at <= now()
                                                 LIMIT $3)",
                    )
                    .bind(&workspace)
                    .bind(&source)
                    .bind(EVICTED)
                    .execute(&mut *c)
                    .await?;
                    sqlx::query(
                        "INSERT INTO nv_dependency_lookup_cache(workspace_id, source, request_key, fetched_at, expires_at, http_status, body, body_sha256)
                         VALUES ($1::uuid, $2, $3, clock_timestamp(), clock_timestamp() + make_interval(secs => $4), $5, $6, $7)
                         ON CONFLICT (workspace_id, source, request_key) DO UPDATE
                            SET fetched_at = EXCLUDED.fetched_at, expires_at = EXCLUDED.expires_at,
                                http_status = EXCLUDED.http_status, body = EXCLUDED.body, body_sha256 = EXCLUDED.body_sha256",
                    )
                    .bind(&workspace)
                    .bind(&source)
                    .bind(&key)
                    .bind(f64::from(answer.ttl_seconds.max(1)))
                    .bind(i32::from(status))
                    .bind(&body)
                    .bind(&sha)
                    .execute(&mut *c)
                    .await?;
                }
                Ok(Ok(()))
            })
        })
        .await
    }
}

/// Ends up to [`EVICTED`] charges still `asking` past [`STRANDED_SECONDS`],
/// of `scan` or of any scan, as `unavailable`, not from the cache: a charge
/// whose answer was never recorded (the plane stopped, its runtime went, the
/// record failed) does not read `asking` for ever. Each scan that had one is
/// recorded once in the asset audit. A charge whose record holds its row now
/// is skipped, never waited on; a record that comes after is refused, so the
/// first ending stands.
pub(crate) async fn strand(
    c: &mut sqlx::PgConnection,
    scan: Option<&str>,
    correlation: &str,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "WITH stranded AS (
           UPDATE nv_code_scan_lookups SET status = 'unavailable', from_cache = false
            WHERE lookup_id IN (SELECT lookup_id FROM nv_code_scan_lookups
                                 WHERE status = 'asking' AND asked_at < clock_timestamp() - make_interval(secs => $2)
                                   AND ($1::uuid IS NULL OR scan_id = $1::uuid)
                                 ORDER BY asked_at LIMIT $3 FOR UPDATE SKIP LOCKED)
           RETURNING scan_id)
         INSERT INTO nv_asset_audit(audit_id, workspace_id, at, stage, decision, reason, correlation_id, authority_id, asset_id, job_id, scan_stage)
         SELECT gen_random_uuid(), s.workspace_id, clock_timestamp(), 'scan', 'record', 'lookup_stranded', $4, s.authority_id, s.asset_id,
                s.scan_id, CASE WHEN s.state IN ('running', 'succeeded') THEN s.stage ELSE s.failed_stage END
           FROM nv_code_scans s WHERE s.scan_id IN (SELECT scan_id FROM stranded)",
    )
    .bind(scan)
    .bind(f64::from(STRANDED_SECONDS))
    .bind(EVICTED)
    .bind(correlation)
    .execute(&mut *c)
    .await?;
    Ok(())
}
