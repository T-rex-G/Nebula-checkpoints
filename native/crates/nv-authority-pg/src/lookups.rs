//! A scan's dependency lookups (NX-6, migration 044, ADR-114 §2-§5).
//!
//! The worker names package identifiers; the plane asks a third party about
//! them only if the asset's owner consented to that source, charges every
//! question to the scan before it is asked (never refunded), and keeps each
//! definite answer per workspace with its provenance while it is fresh. Here
//! are the two halves around the outbound request: the charge, judged under
//! the lease in one transaction, and the record of how it ended.

use crate::assets::{AssetStore, Outcome, Refused, Scope};
use crate::dependencies::{advisories_of, one_spelling, one_spelling_each};
use crate::scans::{Advisory, Finding, Step, Verdict, audit_step, digest, end, held, renew};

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

/// One of the scan's own OSV lookups, as a publication binds to it.
struct Named {
    kind: String,
    status: String,
    /// Asked by the attempt that publishes; a charge before 046 names none.
    current: bool,
    /// Each in its [`one_spelling`], as `incomplete`.
    subjects: Vec<String>,
    incomplete: Vec<String>,
    answered: Vec<String>,
    /// The ids an OSV batch answer named per subject, when it held them (044).
    advisories: Option<Vec<Vec<String>>>,
}

/// Binds each finding's advisory claims (ADR-114 §5) to the scan's own OSV
/// lookups, of its workspace, asked by the attempt that publishes: never the
/// workspace's cache, another scan's lookups or an earlier attempt's. Each
/// finding gets its state and the advisories to keep, in order; a claim the
/// lookups contradict is the reason the publication is refused. Read only.
pub(crate) async fn bind_advisories(
    c: &mut sqlx::PgConnection,
    step: &Step,
    findings: &[Finding],
) -> Result<Result<Vec<(&'static str, Vec<Advisory>)>, &'static str>, sqlx::Error> {
    use sqlx::Row;
    let named = if findings
        .iter()
        .any(|finding| !finding.advisories.is_empty())
    {
        sqlx::query(
            "SELECT l.kind, l.status, COALESCE(l.attempt = s.attempts, false) AS current, l.subjects, l.incomplete, l.answered,
                    l.advisories::text AS advisories
               FROM nv_code_scan_lookups l JOIN nv_code_scans s ON s.scan_id = l.scan_id
              WHERE l.scan_id = $1::uuid AND l.workspace_id = $2::uuid AND l.kind IN ('osv_query', 'osv_record')",
        )
        .bind(&step.scan_id)
        .bind(&step.workspace_id)
        .fetch_all(&mut *c)
        .await?
        .iter()
        .map(|row| {
            Ok(Named {
                kind: row.try_get("kind")?,
                status: row.try_get("status")?,
                current: row.try_get("current")?,
                subjects: one_spelling_each(&row.try_get::<Vec<String>, _>("subjects")?),
                incomplete: one_spelling_each(&row.try_get::<Vec<String>, _>("incomplete")?),
                answered: row.try_get("answered")?,
                advisories: row
                    .try_get::<Option<String>, _>("advisories")?
                    .and_then(|ids| serde_json::from_str(&ids).ok()),
            })
        })
        .collect::<Result<Vec<_>, sqlx::Error>>()?
    } else {
        Vec::new()
    };
    Ok(findings
        .iter()
        .map(|finding| bind(&named, finding))
        .collect())
}

/// One finding's binding:
///
/// - `not_applicable`: it claims nothing, or names no package version;
/// - `unasked`: no OSV query of the scan named its package version;
/// - `stale`: only an earlier attempt's did;
/// - `unavailable`: this attempt's went unanswered (`asking`, `unavailable`, `rate_limited`);
/// - `checked`: answered, but no answer held the ids for it complete, or a
///   claimed CVE has no answered OSV record (the advisory is kept without it);
/// - `verified`: every id and every CVE is one this attempt's answers named.
///
/// An id absent from every held answer (`advisory_unnamed`), or a CVE an
/// answered record of its id does not name (`advisory_mismatch`), is a claim
/// the plane's own answers contradict.
fn bind(named: &[Named], finding: &Finding) -> Result<(&'static str, Vec<Advisory>), &'static str> {
    let key = finding
        .evidence
        .as_ref()
        .and_then(|evidence| evidence.subject.as_ref())
        .and_then(|s| {
            Some(one_spelling(&format!(
                "{}/{}@{}",
                s.ecosystem.as_ref()?,
                s.package.as_ref()?,
                s.version.as_ref()?
            )))
        });
    let Some(key) = key.filter(|_| !finding.advisories.is_empty()) else {
        return Ok(("not_applicable", Vec::new()));
    };
    let queries: Vec<&Named> = named
        .iter()
        .filter(|one| one.kind == "osv_query" && one.subjects.contains(&key))
        .collect();
    if queries.is_empty() {
        return Ok(("unasked", Vec::new()));
    }
    let current: Vec<&Named> = queries.into_iter().filter(|one| one.current).collect();
    if current.is_empty() {
        return Ok(("stale", Vec::new()));
    }
    if !current
        .iter()
        .any(|one| matches!(one.status.as_str(), "checked" | "unknown"))
    {
        return Ok(("unavailable", Vec::new()));
    }
    // The ids each answer that held them complete named for this package version.
    let held: Vec<&Vec<String>> = current
        .iter()
        .filter(|one| one.status == "checked" && !one.incomplete.contains(&key))
        .filter_map(|one| {
            let at = one.subjects.iter().position(|subject| *subject == key)?;
            one.advisories.as_ref()?.get(at)
        })
        .collect();
    if held.is_empty() {
        return Ok(("checked", Vec::new()));
    }
    let mut verified = true;
    let mut kept = Vec::with_capacity(finding.advisories.len());
    for claim in &finding.advisories {
        if !held.iter().any(|ids| ids.contains(&claim.id)) {
            return Err("advisory_unnamed");
        }
        let cve = match &claim.cve {
            None => None,
            Some(cve) => {
                let records: Vec<&Named> = named
                    .iter()
                    .filter(|one| {
                        one.current
                            && one.kind == "osv_record"
                            && one.status == "checked"
                            && one.subjects.as_slice() == std::slice::from_ref(&claim.id)
                    })
                    .collect();
                if records.is_empty() {
                    verified = false;
                    None
                } else if records.iter().any(|one| one.answered.contains(cve)) {
                    Some(cve.clone())
                } else {
                    return Err("advisory_mismatch");
                }
            }
        };
        kept.push(Advisory {
            id: claim.id.clone(),
            cve,
        });
    }
    Ok((if verified { "verified" } else { "checked" }, kept))
}

#[cfg(test)]
mod binding {
    use super::{Named, bind};
    use crate::dependencies::one_spelling_each;
    use crate::scans::{Advisory, Finding};
    use serde_json::json;

    const KEY: &str = "npm/lodash@4.17.20";

    /// A dependency finding on lodash 4.17.20 that claims the given advisories.
    fn claiming(claims: &[(&str, Option<&str>)]) -> Finding {
        Finding {
            finding_id: "DEP-003:lodash".to_owned(),
            rule_id: "DEP-003".to_owned(),
            category: "dependency".to_owned(),
            severity: "serious".to_owned(),
            verdict: "confirmed".to_owned(),
            title: "A known-vulnerable dependency".to_owned(),
            why: "OSV names it".to_owned(),
            fix: "Upgrade".to_owned(),
            path: None,
            line: None,
            evidence: serde_json::from_value(json!({
                "v": 1, "kind": "fact", "subject": { "package": "lodash", "version": "4.17.20", "ecosystem": "npm" }
            }))
            .ok(),
            advisories: claims
                .iter()
                .map(|(id, cve)| Advisory {
                    id: (*id).to_owned(),
                    cve: cve.map(str::to_owned),
                })
                .collect(),
            advisory_binding: None,
        }
    }

    /// An OSV batch query of this scan that named `KEY` with `ids`.
    fn query(status: &str, current: bool, ids: Option<&[&str]>) -> Named {
        Named {
            kind: "osv_query".to_owned(),
            status: status.to_owned(),
            current,
            subjects: vec![KEY.to_owned()],
            incomplete: Vec::new(),
            answered: Vec::new(),
            advisories: ids.map(|ids| vec![ids.iter().map(|id| (*id).to_owned()).collect()]),
        }
    }

    /// An answered OSV record of `id` naming `aliases`.
    fn record(id: &str, aliases: &[&str]) -> Named {
        Named {
            kind: "osv_record".to_owned(),
            status: "checked".to_owned(),
            current: true,
            subjects: vec![id.to_owned()],
            incomplete: Vec::new(),
            answered: aliases.iter().map(|alias| (*alias).to_owned()).collect(),
            advisories: None,
        }
    }

    const GHSA: &str = "GHSA-35jh-r3h4-6jhm";
    const CVE: &str = "CVE-2021-23337";

    #[test]
    fn a_finding_that_claims_nothing_is_not_applicable() {
        assert_eq!(
            bind(&[query("checked", true, Some(&[GHSA]))], &claiming(&[])),
            Ok(("not_applicable", Vec::new()))
        );
    }

    #[test]
    fn a_claim_without_a_package_version_is_not_applicable() {
        let mut finding = claiming(&[(GHSA, None)]);
        finding.evidence = None;
        assert_eq!(
            bind(&[query("checked", true, Some(&[GHSA]))], &finding),
            Ok(("not_applicable", Vec::new()))
        );
    }

    #[test]
    fn a_package_no_lookup_of_the_scan_named_is_unasked() {
        let mut other = query("checked", true, Some(&[GHSA]));
        other.subjects = vec!["npm/lodash@4.17.21".to_owned()];
        assert_eq!(
            bind(&[other], &claiming(&[(GHSA, None)])),
            Ok(("unasked", Vec::new()))
        );
        assert_eq!(
            bind(&[], &claiming(&[(GHSA, None)])),
            Ok(("unasked", Vec::new()))
        );
    }

    /// `requirements.txt` says `PyYAML`, another says `pyyaml`: the engine asks
    /// once and publishes a finding for each.
    #[test]
    fn a_pypi_name_asked_about_in_one_spelling_answers_for_every_spelling() {
        let mut asked = query("checked", true, Some(&[GHSA]));
        asked.subjects = one_spelling_each(&["pypi/PyYAML@5.3".to_owned()]);
        let kept = vec![Advisory {
            id: GHSA.to_owned(),
            cve: None,
        }];
        for name in ["PyYAML", "pyyaml", "py.yaml"] {
            let mut finding = claiming(&[(GHSA, None)]);
            finding.evidence = serde_json::from_value(json!({
                "v": 1, "kind": "fact", "subject": { "package": name, "version": "5.3", "ecosystem": "pypi" }
            }))
            .ok();
            let expected = if name == "py.yaml" {
                ("unasked", Vec::new())
            } else {
                ("verified", kept.clone())
            };
            assert_eq!(
                bind(std::slice::from_ref(&asked), &finding),
                Ok(expected),
                "{name}"
            );
        }
    }

    #[test]
    fn only_an_earlier_attempt_answering_is_stale_and_keeps_nothing() {
        assert_eq!(
            bind(
                &[query("checked", false, Some(&[GHSA]))],
                &claiming(&[(GHSA, None)])
            ),
            Ok(("stale", Vec::new()))
        );
    }

    #[test]
    fn an_unanswered_lookup_is_unavailable_whatever_it_left() {
        for status in ["asking", "unavailable", "rate_limited"] {
            assert_eq!(
                bind(
                    &[query(status, true, Some(&[GHSA]))],
                    &claiming(&[(GHSA, None)])
                ),
                Ok(("unavailable", Vec::new())),
                "{status}"
            );
        }
    }

    #[test]
    fn an_answer_without_the_ids_or_incomplete_for_the_package_is_only_checked() {
        assert_eq!(
            bind(&[query("checked", true, None)], &claiming(&[(GHSA, None)])),
            Ok(("checked", Vec::new()))
        );
        let mut partial = query("checked", true, Some(&[GHSA]));
        partial.incomplete = vec![KEY.to_owned()];
        assert_eq!(
            bind(&[partial], &claiming(&[(GHSA, None)])),
            Ok(("checked", Vec::new()))
        );
    }

    #[test]
    fn every_id_and_alias_named_by_this_attempt_is_verified_and_kept() {
        let named = [query("checked", true, Some(&[GHSA])), record(GHSA, &[CVE])];
        let kept = vec![Advisory {
            id: GHSA.to_owned(),
            cve: Some(CVE.to_owned()),
        }];
        assert_eq!(
            bind(&named, &claiming(&[(GHSA, Some(CVE))])),
            Ok(("verified", kept))
        );
    }

    #[test]
    fn a_cve_with_no_answered_record_is_kept_without_it_and_only_checked() {
        let kept = vec![Advisory {
            id: GHSA.to_owned(),
            cve: None,
        }];
        assert_eq!(
            bind(
                &[query("checked", true, Some(&[GHSA]))],
                &claiming(&[(GHSA, Some(CVE))])
            ),
            Ok(("checked", kept))
        );
    }

    #[test]
    fn an_id_no_answer_named_refuses_the_publication() {
        let named = [query("checked", true, Some(&[GHSA]))];
        assert_eq!(
            bind(&named, &claiming(&[("GHSA-fabricated-0000", None)])),
            Err("advisory_unnamed")
        );
    }

    #[test]
    fn a_cve_the_record_of_its_id_does_not_name_refuses_the_publication() {
        let named = [query("checked", true, Some(&[GHSA])), record(GHSA, &[CVE])];
        assert_eq!(
            bind(&named, &claiming(&[(GHSA, Some("CVE-2099-0001"))])),
            Err("advisory_mismatch")
        );
    }

    #[test]
    fn an_earlier_attempts_record_does_not_confirm_a_cve() {
        let mut earlier = record(GHSA, &[CVE]);
        earlier.current = false;
        let kept = vec![Advisory {
            id: GHSA.to_owned(),
            cve: None,
        }];
        assert_eq!(
            bind(
                &[query("checked", true, Some(&[GHSA])), earlier],
                &claiming(&[(GHSA, Some(CVE))])
            ),
            Ok(("checked", kept))
        );
    }
}
