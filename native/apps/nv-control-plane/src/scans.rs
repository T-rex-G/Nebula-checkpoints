//! Code security scans (NX-5, ADR-113): an owner asks for a scan of a
//! selected repository at its default branch's current commit; a worker
//! claims it and reads the source only through this broker; the findings land
//! only if the authority still covers them.
//!
//! Separation. The control plane admits and publishes; the broker reads
//! GitHub with a token minted for that one repository and kept here; the
//! worker (a separate process running Uranus 3.0.0) sees source text and a
//! lease token, never a provider credential. Every broker step and the
//! publication re-read the scan's authority, epoch and requester in the same
//! transaction as their write (`judge_scan`), so a revocation, a moved epoch
//! or a cancellation stops the work at the next step.
//!
//! The worker routes exist only when a worker secret is configured; the
//! worker presents it (compared by digest) and, per scan, its lease token.

use axum::body::Bytes;
use axum::extract::{DefaultBodyLimit, Path, RawQuery, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use nv_authority::asset::{Action, Stage};
use nv_authority::connection::{ScanFacts, ScanVerdict, judge_scan};
use nv_authority::session::is_lower_uuid;
use nv_authority_pg::assets::Refused;
use nv_authority_pg::scans::{Admitted, Budget, Ending, Finding, Step, Verdict};
use nv_github::{GithubError, codec};
use serde_json::{Value, json};

use crate::assets::{Assets, caller, finish, look, refuse, refused, unavailable};
use crate::mint_correlation_id;

pub const PREFIX: &str = "/api/code-security/v1";
pub const WORKER_PREFIX: &str = "/internal/scans/v1";
/// Uranus as the worker runs it; a worker that runs another refuses to publish.
pub const ENGINE_VERSION: &str = "3.0.0";
const LEASE_SECONDS: u32 = 60;
/// The most one file may be.
const FILE_LIMIT_BYTES: usize = 1024 * 1024;
/// The control plane's own body bound (`BODY_LIMIT_BYTES`): the worker sends
/// at most this many findings, and says in its coverage when it held some back.
const PUBLISH_LIMIT_BYTES: usize = crate::BODY_LIMIT_BYTES;
const MAX_FINDINGS: usize = 5_000;

fn verdict(step: &Step, stage: Stage, action: Action, issuer: &str) -> Verdict {
    let facts = ScanFacts {
        stage,
        action,
        workspace_id: &step.workspace_id,
        asset_id: &step.asset_id,
        requester: &step.requested_by,
        role: step.role.as_deref(),
        authority: step.authority.as_ref().map(|found| &found.grant),
        current_epoch: step
            .authority
            .as_ref()
            .map_or(0, |found| found.current_epoch),
        admitted_authority: &step.authority_id,
        admitted_epoch: step.authority_epoch,
        cancel_requested: step.cancel_requested,
        out_of_time: step.out_of_time,
        issuer,
        now: step.now,
    };
    match judge_scan(&facts) {
        ScanVerdict::Go => Verdict::Go,
        ScanVerdict::Cancelled => Verdict::Stop(Ending::Cancelled, "cancelled"),
        ScanVerdict::OutOfTime => Verdict::Stop(Ending::Failed, "time_budget"),
        ScanVerdict::Fenced(reason) => Verdict::Stop(Ending::Fenced, reason),
    }
}

fn provider_failure(error: GithubError, correlation: &str) -> Response {
    let _ = error;
    refuse(
        StatusCode::BAD_GATEWAY,
        "PROVIDER_UNAVAILABLE",
        "GitHub could not be asked right now. Try again.",
        correlation,
    )
}

/// An owner's request for a scan: admitted by `judge_scan` at admission (a
/// stale proof is verified again first), the default branch's commit resolved
/// with a token for that repository alone, and the scan recorded once.
#[allow(clippy::too_many_lines)] // one admission, each refusal at the step that finds it
async fn request_scan(State(assets): State<Assets>, headers: HeaderMap, body: Bytes) -> Response {
    let correlation = mint_correlation_id();
    let who = match caller(&assets, &headers, &correlation).await {
        Ok(who) => who,
        Err(response) => return response,
    };
    let asset = serde_json::from_slice::<Value>(&body)
        .ok()
        .and_then(|value| {
            value
                .get("assetId")
                .and_then(Value::as_str)
                .map(str::to_owned)
        })
        .filter(|id| is_lower_uuid(id));
    let Some(asset) = asset else {
        return refuse(
            StatusCode::BAD_REQUEST,
            "SCAN_REQUEST_INVALID",
            "Name a selected repository to scan.",
            &correlation,
        );
    };
    let key = headers
        .get("idempotency-key")
        .and_then(|value| value.to_str().ok())
        .filter(|key| {
            (8..=128).contains(&key.len())
                && key
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b':' | b'-'))
        })
        .map(str::to_owned)
        .or_else(|| codec::random_value(24));
    let Some(key) = key else {
        return unavailable(&correlation);
    };
    let mut reverified = false;
    let found = loop {
        let found = match assets
            .store
            .authority(
                Some((&who.principal, &who.workspace)),
                &who.workspace,
                &asset,
            )
            .await
        {
            Ok(Ok(Some(found))) => found,
            Ok(Ok(None)) => {
                return refuse(
                    StatusCode::CONFLICT,
                    "SCAN_NOT_SELECTED",
                    "Select the repository before scanning it.",
                    &correlation,
                );
            }
            Ok(Err(refusal)) => return refused(refusal, &correlation),
            Err(_) => return unavailable(&correlation),
        };
        let facts = ScanFacts {
            stage: Stage::Admission,
            action: Action::RunAnalysis,
            workspace_id: &who.workspace,
            asset_id: &asset,
            requester: &who.principal,
            role: Some("owner"),
            authority: Some(&found.grant),
            current_epoch: found.current_epoch,
            admitted_authority: &found.grant.authority_id,
            admitted_epoch: found.grant.epoch,
            cancel_requested: false,
            out_of_time: false,
            issuer: &assets.issuer,
            now: nv_authority::session::Instant::from_micros(crate::assets::now_micros()),
        };
        match judge_scan(&facts) {
            ScanVerdict::Go => break found,
            ScanVerdict::Fenced("proof_stale") if !reverified => {
                reverified = true;
                let facts = assets
                    .store
                    .connection_for_asset(&who.principal, &who.workspace, &asset)
                    .await;
                let Ok(Ok(connection)) = facts else {
                    return unavailable(&correlation);
                };
                match look(
                    &assets,
                    connection.installation_id,
                    Some(connection.account_id),
                    None,
                    "admission",
                )
                .await
                {
                    Ok(seen) => {
                        if assets
                            .store
                            .record_verification(
                                Some((&who.principal, &who.workspace)),
                                &connection.connection_id,
                                connection.revision,
                                &assets.issuer,
                                seen,
                                &correlation,
                            )
                            .await
                            .is_err()
                        {
                            return unavailable(&correlation);
                        }
                    }
                    Err(error) => return provider_failure(error, &correlation),
                }
            }
            other => {
                let reason = match other {
                    ScanVerdict::Fenced(reason) => reason,
                    _ => "refused",
                };
                let _ = assets
                    .store
                    .record(
                        Some(&who.workspace),
                        "admission",
                        "deny",
                        reason,
                        &correlation,
                        Some(&who.principal),
                        None,
                        Some(&asset),
                    )
                    .await;
                return finish(
                    (StatusCode::CONFLICT, Json(json!({ "code": "SCAN_REFUSED", "reason": reason, "error": "The repository's authority does not allow a scan now." })))
                        .into_response(),
                    &correlation,
                );
            }
        }
    };
    let token = match assets
        .repository_token(
            &who.workspace,
            found.installation_id,
            found.provider_repository_id,
            found.current_epoch,
        )
        .await
    {
        Ok(token) => token,
        Err(error) => return provider_failure(error, &correlation),
    };
    let commit = match assets
        .github
        .commit(&token, &found.full_name, &found.default_branch)
        .await
    {
        Ok(commit) => commit,
        Err(error) => return provider_failure(error, &correlation),
    };
    let admitted = Admitted {
        asset_id: &asset,
        authority_id: &found.grant.authority_id,
        authority_epoch: found.grant.epoch,
        idempotency_key: &key,
        commit_sha: &commit,
        engine_version: ENGINE_VERSION,
        ruleset: "uranus-3.0.0",
        budget: Budget::DEFAULT,
    };
    match assets
        .store
        .enqueue_scan(&who.principal, &who.workspace, &admitted, &correlation)
        .await
    {
        Ok(Ok(scan)) => finish(
            (
                StatusCode::ACCEPTED,
                Json(json!({ "scanId": scan.scan_id, "state": scan.state, "scan": scan })),
            )
                .into_response(),
            &correlation,
        ),
        Ok(Err(refusal)) => refused(refusal, &correlation),
        Err(_) => unavailable(&correlation),
    }
}

async fn list_scans(
    State(assets): State<Assets>,
    headers: HeaderMap,
    RawQuery(raw): RawQuery,
) -> Response {
    let correlation = mint_correlation_id();
    let who = match caller(&assets, &headers, &correlation).await {
        Ok(who) => who,
        Err(response) => return response,
    };
    let asset = form_urlencoded::parse(raw.unwrap_or_default().as_bytes())
        .find(|(key, _)| key == "assetId")
        .map(|(_, value)| value.into_owned())
        .filter(|id| is_lower_uuid(id));
    let Some(asset) = asset else {
        return refuse(
            StatusCode::BAD_REQUEST,
            "SCAN_REQUEST_INVALID",
            "Name a repository.",
            &correlation,
        );
    };
    match assets
        .store
        .scans(&who.principal, &who.workspace, &asset)
        .await
    {
        Ok(Ok(scans)) => finish(
            Json(json!({ "scans": scans })).into_response(),
            &correlation,
        ),
        Ok(Err(refusal)) => refused(refusal, &correlation),
        Err(_) => unavailable(&correlation),
    }
}

async fn read_scan(
    State(assets): State<Assets>,
    headers: HeaderMap,
    Path(scan_id): Path<String>,
) -> Response {
    let correlation = mint_correlation_id();
    let who = match caller(&assets, &headers, &correlation).await {
        Ok(who) => who,
        Err(response) => return response,
    };
    if !is_lower_uuid(&scan_id) {
        return refused(Refused::Unknown, &correlation);
    }
    match assets
        .store
        .scan(&who.principal, &who.workspace, &scan_id)
        .await
    {
        Ok(Ok((scan, findings, coverage))) => finish(
            Json(json!({ "scan": scan, "findings": findings, "coverage": coverage }))
                .into_response(),
            &correlation,
        ),
        Ok(Err(refusal)) => refused(refusal, &correlation),
        Err(_) => unavailable(&correlation),
    }
}

async fn cancel_scan(
    State(assets): State<Assets>,
    headers: HeaderMap,
    Path(scan_id): Path<String>,
) -> Response {
    let correlation = mint_correlation_id();
    let who = match caller(&assets, &headers, &correlation).await {
        Ok(who) => who,
        Err(response) => return response,
    };
    if !is_lower_uuid(&scan_id) {
        return refused(Refused::Unknown, &correlation);
    }
    match assets
        .store
        .cancel_scan(&who.principal, &who.workspace, &scan_id, &correlation)
        .await
    {
        Ok(Ok(state)) => finish(
            Json(json!({ "state": state })).into_response(),
            &correlation,
        ),
        Ok(Err(refusal)) => refused(refusal, &correlation),
        Err(_) => unavailable(&correlation),
    }
}

/// Whether the request comes from a configured worker (its secret, by digest).
fn worker(assets: &Assets, headers: &HeaderMap) -> bool {
    let presented = headers
        .get("x-nv-worker")
        .and_then(|value| value.to_str().ok())
        .filter(|secret| (16..=256).contains(&secret.len()));
    match (&assets.worker_digest, presented) {
        (Some(expected), Some(secret)) => codec::sha256_hex(secret.as_bytes()) == **expected,
        _ => false,
    }
}

fn lease_of(headers: &HeaderMap) -> Option<String> {
    headers
        .get("x-nv-lease")
        .and_then(|value| value.to_str().ok())
        .filter(|lease| {
            (32..=128).contains(&lease.len())
                && lease
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
        })
        .map(str::to_owned)
}

fn not_worker(correlation: &str) -> Response {
    refuse(
        StatusCode::UNAUTHORIZED,
        "SCAN_WORKER_REFUSED",
        "Not a scan worker.",
        correlation,
    )
}

fn lapsed(correlation: &str) -> Response {
    refuse(
        StatusCode::CONFLICT,
        "SCAN_LEASE_LAPSED",
        "The scan is no longer held by this lease.",
        correlation,
    )
}

fn stopped(ending_reason: &str, correlation: &str) -> Response {
    finish(
        (
            StatusCode::CONFLICT,
            Json(json!({ "code": "SCAN_STOPPED", "reason": ending_reason })),
        )
            .into_response(),
        correlation,
    )
}

async fn claim(State(assets): State<Assets>, headers: HeaderMap, body: Bytes) -> Response {
    let correlation = mint_correlation_id();
    if !worker(&assets, &headers) {
        return not_worker(&correlation);
    }
    let name = serde_json::from_slice::<Value>(&body)
        .ok()
        .and_then(|value| {
            value
                .get("worker")
                .and_then(Value::as_str)
                .map(str::to_owned)
        })
        .filter(|name| {
            (1..=64).contains(&name.len())
                && name
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b':' | b'-'))
        });
    let (Some(name), Some(lease)) = (name, codec::random_value(32)) else {
        return refuse(
            StatusCode::BAD_REQUEST,
            "SCAN_WORKER_INVALID",
            "Name the worker.",
            &correlation,
        );
    };
    match assets.store.claim_scan(&name, &lease, LEASE_SECONDS).await {
        Ok(Some(claimed)) => finish(
            Json(json!({
                "scanId": claimed.scan_id,
                "leaseToken": claimed.lease_token,
                "commit": claimed.commit_sha,
                "leaseSeconds": LEASE_SECONDS,
                "budget": claimed.budget,
            }))
            .into_response(),
            &correlation,
        ),
        Ok(None) => finish(StatusCode::NO_CONTENT.into_response(), &correlation),
        Err(_) => unavailable(&correlation),
    }
}

/// A worker step held to its lease and judged before anything is read.
async fn held_step(
    assets: &Assets,
    headers: &HeaderMap,
    scan_id: &str,
    stage: Stage,
    action: Action,
    correlation: &str,
) -> Result<Step, Response> {
    if !worker(assets, headers) {
        return Err(not_worker(correlation));
    }
    let Some(lease) = lease_of(headers).filter(|_| is_lower_uuid(scan_id)) else {
        return Err(lapsed(correlation));
    };
    let issuer = assets.issuer.to_string();
    match assets
        .store
        .step(
            scan_id,
            &lease,
            LEASE_SECONDS,
            move |step| verdict(step, stage, action, &issuer),
            correlation,
        )
        .await
    {
        Ok(Ok((step, Verdict::Go))) => Ok(step),
        Ok(Ok((_, Verdict::Stop(_, reason)))) => Err(stopped(reason, correlation)),
        Ok(Err(_)) => Err(lapsed(correlation)),
        Err(_) => Err(unavailable(correlation)),
    }
}

async fn heartbeat(
    State(assets): State<Assets>,
    headers: HeaderMap,
    Path(scan_id): Path<String>,
) -> Response {
    let correlation = mint_correlation_id();
    match held_step(
        &assets,
        &headers,
        &scan_id,
        Stage::PreAction,
        Action::RunAnalysis,
        &correlation,
    )
    .await
    {
        Ok(_) => finish(Json(json!({ "go": true })).into_response(), &correlation),
        Err(response) => response,
    }
}

/// The commit's tree as the worker may read it: blobs only; a symbolic link,
/// a submodule or anything else is listed as skipped with its reason, never
/// followed.
async fn tree(
    State(assets): State<Assets>,
    headers: HeaderMap,
    Path(scan_id): Path<String>,
) -> Response {
    let correlation = mint_correlation_id();
    let step = match held_step(
        &assets,
        &headers,
        &scan_id,
        Stage::PreAction,
        Action::ReadContent,
        &correlation,
    )
    .await
    {
        Ok(step) => step,
        Err(response) => return response,
    };
    let Some(found) = step.authority.as_ref() else {
        return lapsed(&correlation);
    };
    let read = async {
        let token = assets
            .repository_token(
                &step.workspace_id,
                found.installation_id,
                found.provider_repository_id,
                found.current_epoch,
            )
            .await?;
        assets
            .github
            .tree(&token, &found.full_name, &step.commit_sha)
            .await
    };
    match read.await {
        Ok(tree) => {
            let mut entries = Vec::new();
            let mut skipped = Vec::new();
            for entry in tree.entries {
                match (entry.kind.as_str(), entry.mode.as_str()) {
                    ("blob", "100644" | "100755") => entries
                        .push(json!({ "path": entry.path, "sha": entry.sha, "size": entry.size })),
                    ("blob", "120000") => {
                        skipped.push(json!({ "path": entry.path, "reason": "symlink" }));
                    }
                    ("commit", _) => {
                        skipped.push(json!({ "path": entry.path, "reason": "submodule" }));
                    }
                    ("tree", _) => {}
                    _ => skipped.push(json!({ "path": entry.path, "reason": "unsupported_entry" })),
                }
            }
            finish(
                Json(
                    json!({ "entries": entries, "skipped": skipped, "truncated": tree.truncated }),
                )
                .into_response(),
                &correlation,
            )
        }
        Err(error) => provider_failure(error, &correlation),
    }
}

/// One blob's text, if it is UTF-8 and within the file bound; otherwise what
/// it is, so the worker can count it as not analysed.
async fn blob(
    State(assets): State<Assets>,
    headers: HeaderMap,
    Path((scan_id, sha)): Path<(String, String)>,
) -> Response {
    let correlation = mint_correlation_id();
    if sha.len() != 40
        || !sha
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return refuse(
            StatusCode::BAD_REQUEST,
            "SCAN_REQUEST_INVALID",
            "Not a blob id.",
            &correlation,
        );
    }
    let step = match held_step(
        &assets,
        &headers,
        &scan_id,
        Stage::PreAction,
        Action::ReadContent,
        &correlation,
    )
    .await
    {
        Ok(step) => step,
        Err(response) => return response,
    };
    let Some(found) = step.authority.as_ref() else {
        return lapsed(&correlation);
    };
    let limit = usize::try_from(step.budget.bytes)
        .unwrap_or(FILE_LIMIT_BYTES)
        .min(FILE_LIMIT_BYTES);
    let read = async {
        let token = assets
            .repository_token(
                &step.workspace_id,
                found.installation_id,
                found.provider_repository_id,
                found.current_epoch,
            )
            .await?;
        assets
            .github
            .blob(&token, &found.full_name, &sha, limit)
            .await
    };
    match read.await {
        Ok(bytes) => match String::from_utf8(bytes) {
            Ok(text) => finish(Json(json!({ "text": text })).into_response(), &correlation),
            Err(_) => finish(
                Json(json!({ "binary": true })).into_response(),
                &correlation,
            ),
        },
        Err(GithubError::TooLarge) => finish(
            Json(json!({ "tooLarge": true })).into_response(),
            &correlation,
        ),
        Err(error) => provider_failure(error, &correlation),
    }
}

fn finding_holds(finding: &Finding) -> bool {
    let text = |value: &str, max: usize| !value.is_empty() && value.len() <= max;
    text(&finding.finding_id, 128)
        && finding
            .finding_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
        && text(&finding.rule_id, 128)
        && text(&finding.category, 64)
        && matches!(
            finding.severity.as_str(),
            "critical" | "serious" | "warning"
        )
        && text(&finding.verdict, 64)
        && text(&finding.title, 300)
        && finding.why.len() <= 4000
        && finding.fix.len() <= 4000
        && finding.path.as_ref().is_none_or(|path| text(path, 4096))
        && finding.line.is_none_or(|line| line >= 1)
}

/// The worker's findings and coverage: published only if the scan's
/// authority still covers them, in the same transaction as the write.
async fn publish(
    State(assets): State<Assets>,
    headers: HeaderMap,
    Path(scan_id): Path<String>,
    body: Bytes,
) -> Response {
    let correlation = mint_correlation_id();
    if !worker(&assets, &headers) {
        return not_worker(&correlation);
    }
    let Some(lease) = lease_of(&headers).filter(|_| is_lower_uuid(&scan_id)) else {
        return lapsed(&correlation);
    };
    let Ok(document) = serde_json::from_slice::<Value>(&body) else {
        return refuse(
            StatusCode::BAD_REQUEST,
            "SCAN_PUBLISH_INVALID",
            "The publication is malformed.",
            &correlation,
        );
    };
    let engine = document
        .get("engine")
        .and_then(|engine| engine.get("version"))
        .and_then(Value::as_str);
    let findings = document
        .get("findings")
        .cloned()
        .and_then(|value| serde_json::from_value::<Vec<Finding>>(value).ok());
    let coverage = document
        .get("coverage")
        .filter(|value| value.is_object())
        .cloned();
    let (Some(findings), Some(coverage)) = (findings, coverage) else {
        return refuse(
            StatusCode::BAD_REQUEST,
            "SCAN_PUBLISH_INVALID",
            "The publication is malformed.",
            &correlation,
        );
    };
    if engine != Some(ENGINE_VERSION)
        || findings.len() > MAX_FINDINGS
        || !findings.iter().all(finding_holds)
    {
        return refuse(
            StatusCode::BAD_REQUEST,
            "SCAN_PUBLISH_INVALID",
            "The publication is malformed.",
            &correlation,
        );
    }
    let issuer = assets.issuer.to_string();
    let judge = move |step: &Step| verdict(step, Stage::PrePublication, Action::Publish, &issuer);
    match assets
        .store
        .publish_scan(&scan_id, &lease, findings, coverage, judge, &correlation)
        .await
    {
        Ok(Ok(Verdict::Go)) => finish(
            Json(json!({ "state": "succeeded" })).into_response(),
            &correlation,
        ),
        Ok(Ok(Verdict::Stop(_, reason))) => stopped(reason, &correlation),
        Ok(Err(_)) => lapsed(&correlation),
        Err(_) => unavailable(&correlation),
    }
}

/// The worker gives up on a scan: its own failure, or a cancellation it saw.
async fn end(
    State(assets): State<Assets>,
    headers: HeaderMap,
    Path(scan_id): Path<String>,
    body: Bytes,
) -> Response {
    let correlation = mint_correlation_id();
    if !worker(&assets, &headers) {
        return not_worker(&correlation);
    }
    let Some(lease) = lease_of(&headers).filter(|_| is_lower_uuid(&scan_id)) else {
        return lapsed(&correlation);
    };
    let reason = serde_json::from_slice::<Value>(&body)
        .ok()
        .and_then(|value| {
            value
                .get("reason")
                .and_then(Value::as_str)
                .map(str::to_owned)
        });
    let (ending, reason) = match reason.as_deref() {
        Some("cancelled") => (Ending::Cancelled, "cancelled"),
        Some("budget_exceeded") => (Ending::Failed, "budget_exceeded"),
        Some("engine_error") => (Ending::Failed, "engine_error"),
        Some("source_unavailable") => (Ending::Failed, "source_unavailable"),
        _ => (Ending::Failed, "worker_failed"),
    };
    match assets.store.end_scan(&scan_id, &lease, ending, reason, &correlation).await {
        Ok(Ok(())) => finish(Json(json!({ "state": if ending == Ending::Cancelled { "cancelled" } else { "failed" } })).into_response(), &correlation),
        Ok(Err(_)) => lapsed(&correlation),
        Err(_) => unavailable(&correlation),
    }
}

pub fn routes(assets: Assets) -> Router {
    let mut router = Router::new()
        .route(
            &format!("{PREFIX}/scans"),
            post(request_scan)
                .get(list_scans)
                .layer(DefaultBodyLimit::max(4096)),
        )
        .route(&format!("{PREFIX}/scans/{{scan_id}}"), get(read_scan))
        .route(
            &format!("{PREFIX}/scans/{{scan_id}}/cancel"),
            post(cancel_scan),
        );
    if assets.worker_digest.is_some() {
        router = router
            .route(
                &format!("{WORKER_PREFIX}/claim"),
                post(claim).layer(DefaultBodyLimit::max(4096)),
            )
            .route(
                &format!("{WORKER_PREFIX}/{{scan_id}}/heartbeat"),
                post(heartbeat),
            )
            .route(&format!("{WORKER_PREFIX}/{{scan_id}}/tree"), get(tree))
            .route(
                &format!("{WORKER_PREFIX}/{{scan_id}}/blob/{{sha}}"),
                get(blob),
            )
            .route(
                &format!("{WORKER_PREFIX}/{{scan_id}}/publish"),
                post(publish).layer(DefaultBodyLimit::max(PUBLISH_LIMIT_BYTES)),
            )
            .route(
                &format!("{WORKER_PREFIX}/{{scan_id}}/end"),
                post(end).layer(DefaultBodyLimit::max(4096)),
            );
    }
    router.with_state(assets)
}
