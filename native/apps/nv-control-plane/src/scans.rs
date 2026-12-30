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

use std::sync::Arc;

use axum::body::Bytes;
use axum::extract::{DefaultBodyLimit, Path, RawQuery, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use nv_authority::asset::{Action, Stage};
use nv_authority::connection::{
    PinnedRevision, ProviderFailure, ScanFacts, ScanVerdict, judge_scan,
};
use nv_authority::session::is_lower_uuid;
use nv_authority_pg::assets::Authorised;
use nv_authority_pg::assets::Refused;
use nv_authority_pg::findings::Decide;
use nv_authority_pg::inventory::{Component, Inventoried, MAX_COMPONENTS};
use nv_authority_pg::lookups::ADVISORY_RULES;
use nv_authority_pg::scans::{
    ANALYSIS_LIMITS, Admitted, Batch, Budget, Counted, Delivered, Ending, Evidence, Finding,
    Listing, Progress, RUNNING_SCANS, Reserve, Step, TRACED_LANGUAGES, TreeFile, Verdict,
};
use nv_github::codec;
use serde_json::{Value, json};

use crate::assets::{Assets, caller, finish, look, refuse, refused, unavailable};
use crate::lookups::{is_advisory_id, is_cve, keep_declared};
use crate::mint_correlation_id;
use crate::provider::{RepositoryProvider, pinned_tree};

pub const PREFIX: &str = "/api/code-security/v1";
pub const WORKER_PREFIX: &str = "/internal/scans/v1";
/// Uranus as the worker runs it; a worker that runs another refuses to publish.
pub const ENGINE_VERSION: &str = "3.0.0";
/// The ruleset a scan is queued for; what a worker ran it declares by digest.
pub(crate) const RULESET: &str = "uranus-3.0.0";
pub(crate) const LEASE_SECONDS: u32 = 60;
/// The most one file may be.
const FILE_LIMIT_BYTES: usize = 1024 * 1024;
/// The most blobs one batched read may name (the worker's
/// `MAX_TEXTS_PER_QUERY`, scan-worker.ts), the most listed bytes the blobs
/// it is granted may come to, and how many of them GitHub is asked for at
/// once. A batch's texts are held here until they are sent.
const BATCH_BLOBS: usize = 100;
const BATCH_BYTES: u64 = 4 * 1024 * 1024;
const BATCH_FETCHES: usize = 8;
/// A batched read's body: a hundred quoted blob ids, and room around them.
const BATCH_REQUEST_LIMIT_BYTES: usize = 8192;
/// The control plane's own body bound (`BODY_LIMIT_BYTES`): the worker sends
/// at most this many findings, and says in its coverage when it held some back.
const PUBLISH_LIMIT_BYTES: usize = crate::BODY_LIMIT_BYTES;
const MAX_FINDINGS: usize = 5_000;
/// The component inventory is bounded as the publication is: at most 5,000
/// rows, the worker holding back the last until the body fits.
const COMPONENTS_LIMIT_BYTES: usize = crate::BODY_LIMIT_BYTES;
/// The most components an engine may say it listed before its bound.
const LISTED_MAX: u64 = 1_000_000;
/// A heartbeat's body: a stage and two counts.
const HEARTBEAT_LIMIT_BYTES: usize = 1024;
/// The most a count in a heartbeat's progress may be (the worker's
/// `PROGRESS_COUNT_MAX`, scan-worker.ts).
const PROGRESS_COUNT_MAX: u64 = 1_000_000;

pub(crate) fn verdict(step: &Step, stage: Stage, action: Action, issuer: &str) -> Verdict {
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

/// The revision a scan's reads hold to: its repository, under this
/// deployment's provider and issuer, at the commit pinned at admission.
fn pin_of(
    assets: &Assets,
    found: &Authorised,
    commit: &str,
) -> Result<PinnedRevision, ProviderFailure> {
    let identity = assets.identity(found.installation_id, found.provider_repository_id)?;
    PinnedRevision::new(identity, commit).ok_or(ProviderFailure::Configuration)
}

fn provider_failure(error: ProviderFailure, correlation: &str) -> Response {
    let _ = error;
    refuse(
        StatusCode::BAD_GATEWAY,
        "PROVIDER_UNAVAILABLE",
        "GitHub could not be asked right now. Try again.",
        correlation,
    )
}

/// An admission GitHub could not answer: refused as [`provider_failure`],
/// and recorded against the asset first, so the request is not lost from
/// the workspace's activity. The error's words stay here.
pub(crate) async fn admission_unavailable(
    assets: &Assets,
    who: &crate::assets::Caller,
    asset: &str,
    error: ProviderFailure,
    correlation: &str,
) -> Response {
    let _ = assets
        .store
        .record(
            Some(&who.workspace),
            "admission",
            "deny",
            "provider_unavailable",
            correlation,
            Some(&who.principal),
            None,
            Some(asset),
        )
        .await;
    provider_failure(error, correlation)
}

/// How often one request asks GitHub again for a connection an event moved
/// while it was being asked.
const VERIFICATIONS: usize = 3;

/// Verifies the repository's connection for a request that met a stale proof.
/// An event applied while GitHub is asked moves the connection's revision, and
/// what GitHub answered before it is then not recorded: GitHub is asked again
/// for the connection as it now stands. A connection that keeps moving is
/// refused as changed, which the request's key may ask again.
async fn verify_anew(
    assets: &Assets,
    who: &crate::assets::Caller,
    asset: &str,
    correlation: &str,
) -> Result<(), Response> {
    for _ in 0..VERIFICATIONS {
        let connection = match assets
            .store
            .connection_for_asset(&who.principal, &who.workspace, asset)
            .await
        {
            Ok(Ok(connection)) => connection,
            Ok(Err(refusal)) => return Err(refused(refusal, correlation)),
            Err(_) => return Err(unavailable(correlation)),
        };
        let seen = match look(
            assets,
            connection.installation_id,
            Some(connection.account_id),
            None,
            "admission",
        )
        .await
        {
            Ok(seen) => seen,
            Err(error) => {
                return Err(admission_unavailable(assets, who, asset, error, correlation).await);
            }
        };
        match assets
            .store
            .record_verification(
                Some((&who.principal, &who.workspace)),
                &connection.connection_id,
                connection.revision,
                &assets.issuer,
                seen,
                correlation,
            )
            .await
        {
            Ok(Ok(())) => return Ok(()),
            // Audited where it was refused.
            Ok(Err(Refused::Changed)) => {}
            Ok(Err(refusal)) => return Err(refused(refusal, correlation)),
            Err(_) => return Err(unavailable(correlation)),
        }
    }
    let _ = assets
        .store
        .record(
            Some(&who.workspace),
            "admission",
            "deny",
            Refused::Changed.reason(),
            correlation,
            Some(&who.principal),
            None,
            Some(asset),
        )
        .await;
    Err(refused(Refused::Changed, correlation))
}

/// The authority an owner's request to read a repository stands on: judged as
/// a scan's admission is, a stale proof verified again first, and what is
/// refused recorded against the asset.
pub(crate) async fn admitted(
    assets: &Assets,
    who: &crate::assets::Caller,
    asset: &str,
    correlation: &str,
) -> Result<Authorised, Response> {
    let mut reverified = false;
    loop {
        let found = match assets
            .store
            .authority(
                Some((&who.principal, &who.workspace)),
                &who.workspace,
                asset,
            )
            .await
        {
            Ok(Ok(Some(found))) => found,
            Ok(Ok(None)) => {
                return Err(refuse(
                    StatusCode::CONFLICT,
                    "SCAN_NOT_SELECTED",
                    "Select the repository before scanning it.",
                    correlation,
                ));
            }
            Ok(Err(refusal)) => return Err(refused(refusal, correlation)),
            Err(_) => return Err(unavailable(correlation)),
        };
        let reason = match allows(
            &assets.issuer,
            [&who.workspace, asset, &who.principal],
            (&found.grant.authority_id, found.grant.epoch),
            Some(&found),
        ) {
            Ok(()) => return Ok(found),
            Err("proof_stale") if !reverified => {
                reverified = true;
                verify_anew(assets, who, asset, correlation).await?;
                continue;
            }
            Err(reason) => reason,
        };
        let _ = assets
            .store
            .record(
                Some(&who.workspace),
                "admission",
                "deny",
                reason,
                correlation,
                Some(&who.principal),
                None,
                Some(asset),
            )
            .await;
        return Err(finish(
            (StatusCode::CONFLICT, Json(json!({ "code": "SCAN_REFUSED", "reason": reason, "error": "The repository's authority does not allow a scan now." })))
                .into_response(),
            correlation,
        ));
    }
}

/// Whether the asset's authority, as it is `now`, lets an owner have it
/// scanned, judged as any scan's admission is; `admitted` is the authority
/// and epoch the request was made under. Else why not.
pub(crate) fn allows(
    issuer: &str,
    [workspace, asset, owner]: [&str; 3],
    (authority, epoch): (&str, u64),
    now: Option<&Authorised>,
) -> Result<(), &'static str> {
    let facts = ScanFacts {
        stage: Stage::Admission,
        action: Action::RunAnalysis,
        workspace_id: workspace,
        asset_id: asset,
        requester: owner,
        role: Some("owner"),
        authority: now.map(|found| &found.grant),
        current_epoch: now.map_or(0, |found| found.current_epoch),
        admitted_authority: authority,
        admitted_epoch: epoch,
        cancel_requested: false,
        out_of_time: false,
        issuer,
        now: nv_authority::session::Instant::from_micros(crate::assets::now_micros()),
    };
    match judge_scan(&facts) {
        ScanVerdict::Go => Ok(()),
        ScanVerdict::Fenced(reason) => Err(reason),
        ScanVerdict::Cancelled | ScanVerdict::OutOfTime => Err("refused"),
    }
}

/// The repository's default branch, and the commit it is at, both asked for
/// now with a token for that repository alone.
pub(crate) async fn pin_head(
    assets: &Assets,
    workspace: &str,
    found: &Authorised,
) -> Result<(String, PinnedRevision), ProviderFailure> {
    let identity = assets.identity(found.installation_id, found.provider_repository_id)?;
    let token = assets
        .repository_token(workspace, &identity, found.current_epoch)
        .await?;
    let github = &assets.github;
    let at = github.locate(&token, &identity, &found.full_name).await?;
    let pin = github
        .pin(&token, &identity, &at.locator, &at.branch)
        .await?;
    Ok((at.branch, pin))
}

/// [`pin_head`] for an owner's request. When the repository is not where it
/// was, its connection is verified again first, once: that reads its name by
/// its id, and what the owner may read with it.
pub(crate) async fn pinned(
    assets: &Assets,
    who: &crate::assets::Caller,
    asset: &str,
    mut found: Authorised,
    correlation: &str,
) -> Result<(Authorised, String, PinnedRevision), Response> {
    let mut asked = pin_head(assets, &who.workspace, &found).await;
    if matches!(asked, Err(ProviderFailure::NotFound)) {
        verify_anew(assets, who, asset, correlation).await?;
        found = admitted(assets, who, asset, correlation).await?;
        asked = pin_head(assets, &who.workspace, &found).await;
    }
    match asked {
        Ok((branch, pin)) => Ok((found, branch, pin)),
        Err(error) => Err(admission_unavailable(assets, who, asset, error, correlation).await),
    }
}

/// The most bytes of findings one answer carries, or of what is known of
/// dependencies, under the 4 MiB the server's bridge relays
/// (`apps/api/src/http/routes/native-assets.ts`), which refuses an answer
/// over it whole.
pub(crate) const STANDING_BYTES: usize = 3 * 1024 * 1024 + 512 * 1024;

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
    let document = serde_json::from_slice::<Value>(&body).ok();
    let asset = document
        .as_ref()
        .and_then(|value| value.get("assetId"))
        .and_then(Value::as_str)
        .map(str::to_owned)
        .filter(|id| is_lower_uuid(id));
    let Some(asset) = asset else {
        return refuse(
            StatusCode::BAD_REQUEST,
            "SCAN_REQUEST_INVALID",
            "Name a selected repository to scan.",
            &correlation,
        );
    };
    // The request's own key, from its header or its body, so a retry of the
    // same request is the same scan; a key in either that is not well formed
    // refuses rather than falling back to a new one.
    let well_formed = |key: &str| {
        (8..=128).contains(&key.len())
            && key
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b':' | b'-'))
    };
    let given = headers
        .get("idempotency-key")
        .map(|value| value.to_str().unwrap_or_default().to_owned())
        .or_else(|| {
            document
                .as_ref()
                .and_then(|value| value.get("idempotencyKey"))
                .map(|value| value.as_str().unwrap_or_default().to_owned())
        });
    if given.as_deref().is_some_and(|key| !well_formed(key)) {
        return refuse(
            StatusCode::BAD_REQUEST,
            "SCAN_REQUEST_INVALID",
            "The request's idempotency key is not well formed.",
            &correlation,
        );
    }
    let key = given.or_else(|| codec::random_value(24));
    let Some(key) = key else {
        return unavailable(&correlation);
    };
    let found = match admitted(&assets, &who, &asset, &correlation).await {
        Ok(found) => found,
        Err(response) => return response,
    };
    // The default branch's commit is pinned here: every read of the scan is of it.
    let asked = std::time::Instant::now();
    let (found, branch, pin) = match pinned(&assets, &who, &asset, found, &correlation).await {
        Ok(pinned) => pinned,
        Err(response) => return response,
    };
    let admitted = Admitted {
        asset_id: &asset,
        authority_id: &found.grant.authority_id,
        authority_epoch: found.grant.epoch,
        idempotency_key: &key,
        branch: &branch,
        commit_sha: pin.revision(),
        asked,
        engine_version: ENGINE_VERSION,
        ruleset: RULESET,
        budget: Budget::DEFAULT,
    };
    // Judged again in the transaction that records the scan: an authority
    // that moved since it was read above is not queued.
    let issuer = assets.issuer.clone();
    let (workspace, principal, asset_id) =
        (who.workspace.clone(), who.principal.clone(), asset.clone());
    let (admitted_authority, admitted_epoch) =
        (found.grant.authority_id.clone(), found.grant.epoch);
    let judge = move |now: Option<&Authorised>| {
        allows(
            &issuer,
            [&workspace, &asset_id, &principal],
            (&admitted_authority, admitted_epoch),
            now,
        )
    };
    match assets
        .store
        .enqueue_scan(
            &who.principal,
            &who.workspace,
            &admitted,
            judge,
            &correlation,
        )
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

/// What a queued scan waits for beyond its own workspace: whether this
/// deployment takes scan workers at all, when one last asked this plane for a
/// scan, and whether every place was then taken. It names no other
/// workspace and counts nothing of theirs.
pub(crate) fn queue(assets: &Assets) -> Value {
    let seen = assets.store.queue();
    json!({
        "workers": assets.worker_digest.is_some(),
        "workerAskedAt": seen.worker_asked_at,
        "full": seen.full,
        "atOnce": RUNNING_SCANS,
    })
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
            Json(json!({ "scans": scans, "queue": queue(&assets) })).into_response(),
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
            Json(json!({ "scan": scan, "findings": findings, "coverage": coverage, "queue": queue(&assets) }))
                .into_response(),
            &correlation,
        ),
        Ok(Err(refusal)) => refused(refusal, &correlation),
        Err(_) => unavailable(&correlation),
    }
}

/// The workspace's findings as they stand, of every scanned asset or of
/// the one `assetId` names: their history, trend and disposition.
async fn list_findings(
    State(assets): State<Assets>,
    headers: HeaderMap,
    RawQuery(query): RawQuery,
) -> Response {
    let correlation = mint_correlation_id();
    let who = match caller(&assets, &headers, &correlation).await {
        Ok(who) => who,
        Err(response) => return response,
    };
    let asset = query.as_deref().and_then(|query| {
        query
            .split('&')
            .find_map(|pair| pair.strip_prefix("assetId="))
            .map(str::to_owned)
    });
    if asset.as_deref().is_some_and(|id| !is_lower_uuid(id)) {
        return refused(Refused::Unknown, &correlation);
    }
    match assets
        .store
        .findings(&who.principal, &who.workspace, asset.as_deref())
        .await
    {
        Ok(Ok(standing)) => finish(
            Json(standing.within(STANDING_BYTES)).into_response(),
            &correlation,
        ),
        Ok(Err(refusal)) => refused(refusal, &correlation),
        Err(_) => unavailable(&correlation),
    }
}

/// A finding's identity as Uranus writes it: letters, digits, `_` and `-`.
fn is_finding_id(id: &str) -> bool {
    (1..=128).contains(&id.len())
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
}

/// Every decision about one finding of one asset, newest first.
async fn list_decisions(
    State(assets): State<Assets>,
    headers: HeaderMap,
    Path((asset_id, finding_id)): Path<(String, String)>,
) -> Response {
    let correlation = mint_correlation_id();
    let who = match caller(&assets, &headers, &correlation).await {
        Ok(who) => who,
        Err(response) => return response,
    };
    if !is_lower_uuid(&asset_id) || !is_finding_id(&finding_id) {
        return refused(Refused::Unknown, &correlation);
    }
    match assets
        .store
        .decisions(&who.principal, &who.workspace, &asset_id, &finding_id)
        .await
    {
        Ok(Ok(decisions)) => finish(
            Json(json!({ "decisions": decisions })).into_response(),
            &correlation,
        ),
        Ok(Err(refusal)) => refused(refusal, &correlation),
        Err(_) => unavailable(&correlation),
    }
}

/// `YYYY-MM-DD`: the last day an accepted risk stands. The store holds it to
/// a day after today and within a year.
fn is_day(value: &str) -> bool {
    let shaped = value.len() == 10
        && value.bytes().enumerate().all(|(i, b)| {
            if i == 4 || i == 7 {
                b == b'-'
            } else {
                b.is_ascii_digit()
            }
        });
    let part =
        |range: std::ops::Range<usize>| value.get(range).and_then(|text| text.parse::<u32>().ok());
    let (Some(year), Some(month), Some(day)) = (part(0..4), part(5..7), part(8..10)) else {
        return false;
    };
    let leap = (year % 4 == 0 && year % 100 != 0) || year % 400 == 0;
    let last = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if leap => 29,
        2 => 28,
        _ => 0,
    };
    shaped && year >= 1 && (1..=last).contains(&day)
}

/// A released file's lines as the TypeScript compiler numbers them, which
/// is how Uranus places a finding: a line ends at LF, CR (CRLF counting
/// once), U+2028 or U+2029. A count by LF alone would place an honest
/// finding beyond the file.
fn lines_of(text: &str) -> u32 {
    let mut breaks: u32 = 0;
    let mut chars = text.chars().peekable();
    while let Some(ch) = chars.next() {
        match ch {
            '\r' => {
                if chars.peek() == Some(&'\n') {
                    chars.next();
                }
                breaks = breaks.saturating_add(1);
            }
            '\n' | '\u{2028}' | '\u{2029}' => breaks = breaks.saturating_add(1),
            _ => {}
        }
    }
    breaks.saturating_add(1)
}

/// An owner's decision about a finding: accepted as a risk until a day, a
/// false positive, or open again, with the owner's reason. A retry with the
/// same idempotency key is the same decision.
async fn decide(
    State(assets): State<Assets>,
    headers: HeaderMap,
    Path((asset_id, finding_id)): Path<(String, String)>,
    body: Bytes,
) -> Response {
    let correlation = mint_correlation_id();
    let who = match caller(&assets, &headers, &correlation).await {
        Ok(who) => who,
        Err(response) => return response,
    };
    if !is_lower_uuid(&asset_id) || !is_finding_id(&finding_id) {
        return refused(Refused::Unknown, &correlation);
    }
    let invalid = |message: &'static str| {
        refuse(
            StatusCode::BAD_REQUEST,
            "FINDING_DECISION_INVALID",
            message,
            &correlation,
        )
    };
    let Ok(document) = serde_json::from_slice::<Value>(&body) else {
        return invalid("The decision is malformed.");
    };
    let text = |key: &str| document.get(key).and_then(Value::as_str);
    let Some(disposition) = text("disposition")
        .filter(|state| matches!(*state, "open" | "accepted_risk" | "false_positive"))
    else {
        return invalid("Decide open, accepted risk or false positive.");
    };
    let Some(reason) = text("reason").map(str::trim).filter(|reason| {
        (1..=1000).contains(&reason.len()) && !reason.chars().any(char::is_control)
    }) else {
        return invalid("Give a reason of up to 1000 characters.");
    };
    let expires = text("expiresOn");
    match (disposition, expires) {
        ("accepted_risk", Some(on)) if is_day(on) => {}
        ("accepted_risk", _) => return invalid("An accepted risk needs the day it lapses."),
        (_, Some(_)) => return invalid("Only an accepted risk lapses."),
        _ => {}
    }
    let well_formed = |key: &str| {
        (8..=128).contains(&key.len())
            && key
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b':' | b'-'))
    };
    let given = headers
        .get("idempotency-key")
        .map(|value| value.to_str().unwrap_or_default().to_owned())
        .or_else(|| text("idempotencyKey").map(str::to_owned));
    if given.as_deref().is_some_and(|key| !well_formed(key)) {
        return invalid("The request's idempotency key is not well formed.");
    }
    let Some(key) = given.or_else(|| codec::random_value(24)) else {
        return unavailable(&correlation);
    };
    let decision = Decide {
        asset_id: &asset_id,
        finding_id: &finding_id,
        disposition,
        reason,
        expires_at: expires,
        idempotency_key: &key,
    };
    match assets
        .store
        .decide_finding(&who.principal, &who.workspace, decision, &correlation)
        .await
    {
        Ok(Ok(decision)) => finish(
            (StatusCode::CREATED, Json(json!({ "decision": decision }))).into_response(),
            &correlation,
        ),
        Ok(Err(Refused::KeyReused)) => refuse(
            StatusCode::CONFLICT,
            "FINDING_DECISION_KEY_REUSED",
            "That request's key already names another decision. Decide again.",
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

pub(crate) fn lapsed(correlation: &str) -> Response {
    refuse(
        StatusCode::CONFLICT,
        "SCAN_LEASE_LAPSED",
        "The scan is no longer held by this lease.",
        correlation,
    )
}

pub(crate) fn stopped(ending_reason: &str, correlation: &str) -> Response {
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
    let document = serde_json::from_slice::<Value>(&body).ok();
    let name = document
        .as_ref()
        .and_then(|value| value.get("worker"))
        .and_then(Value::as_str)
        .map(str::to_owned)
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
    // The engine the worker runs: this Uranus version, and a ruleset digest
    // that every finding it publishes will carry (the pinned one, if any).
    let engine = document.as_ref().and_then(|value| value.get("engine"));
    let version = engine
        .and_then(|e| e.get("version"))
        .and_then(Value::as_str);
    let ruleset = engine
        .and_then(|e| e.get("ruleset"))
        .and_then(Value::as_str)
        .filter(|digest| is_digest(digest))
        .map(str::to_owned);
    let pinned = |digest: &str| {
        assets
            .ruleset_pin
            .as_deref()
            .is_none_or(|pin| pin == digest)
    };
    let Some(ruleset) = ruleset.filter(|digest| version == Some(ENGINE_VERSION) && pinned(digest))
    else {
        return refuse(
            StatusCode::CONFLICT,
            "SCAN_ENGINE_REFUSED",
            "This broker does not run that engine or ruleset.",
            &correlation,
        );
    };
    match assets
        .store
        .claim_scan(&name, &lease, LEASE_SECONDS, &ruleset, &correlation)
        .await
    {
        Ok(Some(claimed)) => {
            let mut answer = json!({
                "scanId": claimed.scan_id,
                "leaseToken": claimed.lease_token,
                "commit": claimed.commit_sha,
                "leaseSeconds": LEASE_SECONDS,
                "budget": claimed.budget,
                // The budget's time is the scan's, not the attempt's: what is left of it.
                "remainingSeconds": claimed.remaining_seconds,
                // Likewise its files and bytes: what every attempt's reads have left.
                "remainingFiles": claimed.remaining_files,
                "remainingBytes": claimed.remaining_bytes,
            });
            // The credential pass runs only under a key, lent for this asset alone (ADR-120).
            if let (Some(secrets), Some(fields)) = (&assets.scan_secrets, answer.as_object_mut()) {
                fields.insert(
                    "exposure".to_owned(),
                    json!({
                        "key": secrets.for_asset(&claimed.workspace_id, &claimed.asset_id),
                        "keyId": secrets.id(),
                    }),
                );
            }
            finish(Json(answer).into_response(), &correlation)
        }
        Ok(None) => finish(StatusCode::NO_CONTENT.into_response(), &correlation),
        Err(_) => unavailable(&correlation),
    }
}

/// A Uranus ruleset digest: 64 lowercase hexadecimal characters.
fn is_digest(text: &str) -> bool {
    text.len() == 64
        && text
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// The worker's secret and the scan's lease, before any step is judged.
pub(crate) fn worker_lease(
    assets: &Assets,
    headers: &HeaderMap,
    scan_id: &str,
    correlation: &str,
) -> Result<String, Response> {
    if !worker(assets, headers) {
        return Err(not_worker(correlation));
    }
    lease_of(headers)
        .filter(|_| is_lower_uuid(scan_id))
        .ok_or_else(|| lapsed(correlation))
}

/// A worker's heartbeat held to its lease, what it says of its progress
/// recorded with the renewal, and judged before anything is read.
pub(crate) async fn held_step(
    assets: &Assets,
    headers: &HeaderMap,
    scan_id: &str,
    progress: Option<Progress>,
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
        .heartbeat(
            scan_id,
            &lease,
            LEASE_SECONDS,
            progress,
            move |step| verdict(step, Stage::PreAction, Action::RunAnalysis, &issuer),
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

/// What a worker says it is doing, with its heartbeat (an empty body says
/// nothing): one of four stages and, while it counts files, how many of how
/// many, both or neither, done no more than total. Nothing else is accepted:
/// `Err` refuses the body, `Ok(None)` is a bare renewal.
fn progress_of(body: &[u8]) -> Result<Option<Progress>, ()> {
    if body.is_empty() {
        return Ok(None);
    }
    let Ok(Value::Object(fields)) = serde_json::from_slice::<Value>(body) else {
        return Err(());
    };
    let count = |key: &str| match fields.get(key) {
        None => Some(None),
        Some(value) => value
            .as_u64()
            .filter(|count| *count <= PROGRESS_COUNT_MAX)
            .and_then(|count| i32::try_from(count).ok())
            .map(Some),
    };
    let (Some(done), Some(total)) = (count("done"), count("total")) else {
        return Err(());
    };
    let counted = match (done, total) {
        (Some(done), Some(total)) if done <= total => Some(Counted { done, total }),
        (None, None) => None,
        _ => return Err(()),
    };
    let stage = match fields.get("stage").and_then(Value::as_str) {
        Some("reading") => "reading",
        Some("analysing") => "analysing",
        Some("scanning") => "scanning",
        Some("publishing") => "publishing",
        _ => return Err(()),
    };
    fields
        .keys()
        .all(|key| matches!(key.as_str(), "stage" | "done" | "total"))
        .then_some(Some(Progress { stage, counted }))
        .ok_or(())
}

async fn heartbeat(
    State(assets): State<Assets>,
    headers: HeaderMap,
    Path(scan_id): Path<String>,
    body: Bytes,
) -> Response {
    let correlation = mint_correlation_id();
    if !worker(&assets, &headers) {
        return not_worker(&correlation);
    }
    // Refused before the step: a body that does not hold renews nothing.
    let Ok(progress) = progress_of(&body) else {
        return refuse(
            StatusCode::BAD_REQUEST,
            "SCAN_PROGRESS_INVALID",
            "Say the stage as reading, analysing, scanning or publishing, and done no more than total.",
            &correlation,
        );
    };
    match held_step(&assets, &headers, &scan_id, progress, &correlation).await {
        Ok(_) => finish(Json(json!({ "go": true })).into_response(), &correlation),
        Err(response) => response,
    }
}

/// The commit's tree as the worker may read it, as the broker recorded it the
/// first time: blobs only; a symbolic link, a submodule or anything else is
/// listed as skipped with its reason, never followed. Every read of the scan
/// sees this one tree, and only its blobs are served.
async fn tree(
    State(assets): State<Assets>,
    headers: HeaderMap,
    Path(scan_id): Path<String>,
) -> Response {
    let correlation = mint_correlation_id();
    let lease = match worker_lease(&assets, &headers, &scan_id, &correlation) {
        Ok(lease) => lease,
        Err(response) => return response,
    };
    let judge = |issuer: Arc<str>| {
        move |step: &Step| verdict(step, Stage::PreAction, Action::ReadContent, &issuer)
    };
    let recorded = |found: Option<Listing>| {
        assets.store.record_tree(
            &scan_id,
            &lease,
            LEASE_SECONDS,
            found,
            judge(assets.issuer.clone()),
            &correlation,
        )
    };
    let step = match recorded(None).await {
        Ok(Ok((_, Verdict::Go, Some(listing)))) => return listed(&listing, &correlation),
        Ok(Ok((step, Verdict::Go, None))) => step,
        Ok(Ok((_, Verdict::Stop(_, reason), _))) => return stopped(reason, &correlation),
        Ok(Err(_)) => return lapsed(&correlation),
        Err(_) => return unavailable(&correlation),
    };
    let Some(found) = step.authority.as_ref() else {
        return lapsed(&correlation);
    };
    let read = async {
        let pin = pin_of(&assets, found, &step.commit_sha)?;
        let token = assets
            .repository_token(&step.workspace_id, pin.identity(), found.current_epoch)
            .await?;
        pinned_tree(&assets.github, &token, &pin, &found.full_name).await
    };
    let tree = match read.await {
        Ok(tree) => tree,
        Err(error) => return provider_failure(error, &correlation),
    };
    let files = tree
        .entries
        .into_iter()
        .map(|entry| TreeFile {
            path: entry.path,
            kind: entry.kind.as_str().to_owned(),
            sha: entry.blob,
            size: entry.size,
        })
        .collect();
    match recorded(Some(Listing {
        files,
        truncated: tree.truncated,
    }))
    .await
    {
        Ok(Ok((_, Verdict::Go, Some(listing)))) => listed(&listing, &correlation),
        Ok(Ok((_, Verdict::Stop(_, reason), _))) => stopped(reason, &correlation),
        Ok(Ok((_, Verdict::Go, None)) | Err(_)) => lapsed(&correlation),
        Err(_) => unavailable(&correlation),
    }
}

fn listed(listing: &Listing, correlation: &str) -> Response {
    let (blobs, others): (Vec<&TreeFile>, Vec<&TreeFile>) =
        listing.files.iter().partition(|file| file.kind == "blob");
    finish(
        Json(json!({
            "entries": blobs
                .iter()
                .map(|file| json!({ "path": file.path, "sha": file.sha, "size": file.size }))
                .collect::<Vec<_>>(),
            "skipped": others
                .iter()
                .map(|file| json!({ "path": file.path, "reason": file.kind }))
                .collect::<Vec<_>>(),
            "truncated": listing.truncated,
        }))
        .into_response(),
        correlation,
    )
}

/// One blob's text, if it is UTF-8, within the file bound and the blob asked
/// for; otherwise what it is, so the worker can count it as not analysed.
///
/// Three steps, and no transaction open across GitHub's answer: the read is
/// reserved (only a blob of the recorded tree, only within the scan's budget,
/// charged by its listed size and never refunded); GitHub is asked, with a
/// token for this one repository, and the bytes are checked against the
/// blob's git id; then the answer is recorded and the step judged again in
/// one transaction, whose commit releases the text. The text is sent only
/// after that commit, and only if it released it: a lease that lapsed, an
/// authority or a standing that ended, or a cancellation while GitHub was
/// asked, keeps it. Nothing of it is stored.
#[allow(clippy::too_many_lines)] // one read, each refusal at the step that finds it
async fn blob(
    State(assets): State<Assets>,
    headers: HeaderMap,
    Path((scan_id, sha)): Path<(String, String)>,
) -> Response {
    let correlation = mint_correlation_id();
    let lease = match worker_lease(&assets, &headers, &scan_id, &correlation) {
        Ok(lease) => lease,
        Err(response) => return response,
    };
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
    let judge = |issuer: Arc<str>| {
        move |step: &Step| verdict(step, Stage::PreAction, Action::ReadContent, &issuer)
    };
    let file_limit = u64::try_from(FILE_LIMIT_BYTES).unwrap_or(u64::MAX);
    let step = match assets
        .store
        .reserve_blob(
            &scan_id,
            &lease,
            LEASE_SECONDS,
            &sha,
            file_limit,
            judge(assets.issuer.clone()),
            &correlation,
        )
        .await
    {
        Ok(Ok((step, Verdict::Go, Some(Reserve::Granted)))) => step,
        Ok(Ok((_, Verdict::Go, Some(Reserve::TooLarge)))) => {
            return finish(
                Json(json!({ "tooLarge": true })).into_response(),
                &correlation,
            );
        }
        Ok(Ok((_, Verdict::Stop(_, reason), _))) => return stopped(reason, &correlation),
        Ok(Ok((_, Verdict::Go, None)) | Err(_)) => return lapsed(&correlation),
        Err(_) => return unavailable(&correlation),
    };
    let Some(found) = step.authority.as_ref() else {
        return lapsed(&correlation);
    };
    let read = async {
        let pin = pin_of(&assets, found, &step.commit_sha)?;
        let token = assets
            .repository_token(&step.workspace_id, pin.identity(), found.current_epoch)
            .await?;
        assets
            .github
            .read_blob(&token, &pin, &found.full_name, &sha, FILE_LIMIT_BYTES)
            .await
    };
    let (delivered, text, failure) = match read.await {
        Ok(bytes) => match String::from_utf8(bytes) {
            Ok(text) => (
                Delivered::Text(
                    u64::try_from(text.len()).unwrap_or(u64::MAX),
                    lines_of(&text),
                ),
                Some(text),
                None,
            ),
            Err(_) => (Delivered::NotText, None, None),
        },
        Err(ProviderFailure::TooLarge) => (Delivered::TooLarge, None, None),
        Err(error) => (Delivered::Unavailable, None, Some(error)),
    };
    let released = assets
        .store
        .release_blob(
            &scan_id,
            &lease,
            LEASE_SECONDS,
            &sha,
            delivered,
            judge(assets.issuer.clone()),
            &correlation,
        )
        .await;
    match (released, delivered, text) {
        (Ok(Ok((_, Verdict::Go, true))), _, Some(text)) => {
            if keep_declared(&assets, &scan_id, &lease, &[(&sha, &text)])
                .await
                .is_err()
            {
                return unavailable(&correlation);
            }
            finish(Json(json!({ "text": text })).into_response(), &correlation)
        }
        (Ok(Ok((_, Verdict::Go, false))), Delivered::NotText, _) => finish(
            Json(json!({ "binary": true })).into_response(),
            &correlation,
        ),
        (Ok(Ok((_, Verdict::Go, false))), Delivered::TooLarge, _) => finish(
            Json(json!({ "tooLarge": true })).into_response(),
            &correlation,
        ),
        // GitHub's failure, bytes that are not the blob, or text of another
        // size than listed: nothing released, and the worker hears why not.
        (Ok(Ok((_, Verdict::Go, _))), _, _) => {
            provider_failure(failure.unwrap_or(ProviderFailure::Malformed), &correlation)
        }
        (Ok(Ok((_, Verdict::Stop(_, reason), _))), _, _) => stopped(reason, &correlation),
        (Ok(Err(_)), _, _) => lapsed(&correlation),
        (Err(_), _, _) => unavailable(&correlation),
    }
}

/// The blobs one batched read names: a JSON object `{"shas": [...]}` of 1 to
/// `BATCH_BLOBS` distinct git blob ids, and nothing else.
fn shas_of(body: &[u8]) -> Option<Vec<String>> {
    let Ok(Value::Object(fields)) = serde_json::from_slice::<Value>(body) else {
        return None;
    };
    let shas: Vec<String> = fields
        .get("shas")?
        .as_array()?
        .iter()
        .map(|sha| {
            sha.as_str()
                .filter(|sha| is_blob_id(sha))
                .map(str::to_owned)
        })
        .collect::<Option<_>>()?;
    let distinct = shas
        .iter()
        .enumerate()
        .all(|(at, sha)| shas.get(..at).is_some_and(|before| !before.contains(sha)));
    (fields.len() == 1 && (1..=BATCH_BLOBS).contains(&shas.len()) && distinct).then_some(shas)
}

/// A git blob id: 40 lowercase hexadecimal characters.
fn is_blob_id(sha: &str) -> bool {
    sha.len() == 40
        && sha
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Whether GitHub's refusal of one blob would be its refusal of every other:
/// the token, the installation or the rate, not that blob.
const fn refuses_all(error: ProviderFailure) -> bool {
    matches!(
        error,
        ProviderFailure::Configuration
            | ProviderFailure::Unauthorized
            | ProviderFailure::Forbidden
            | ProviderFailure::RateLimited
    )
}

/// Many blobs' texts in one request, each as [`blob`] answers one, under the
/// same checks: the batch is reserved in one step (each blob only of the
/// recorded tree, within the file bound and the scan's budget, charged by its
/// listed size; one blob outside the tree or past the budget ends the scan and
/// nothing of the batch is charged), GitHub is asked for the blobs granted, a
/// few at a time, with one token for this repository and each answer checked
/// against its git id, and the answers are recorded and the step judged again
/// in one step, whose commit releases the texts. Nothing is sent before that
/// commit, and only what it released.
///
/// Each blob is answered in the order asked: its text, or what it is
/// (binary, too large, or unavailable: GitHub did not give that blob), so the
/// worker counts it as not analysed. A refusal from GitHub that would refuse
/// every blob (the token, the installation, the rate) refuses the batch, as
/// a single read is refused. Nothing of it is stored.
#[allow(clippy::too_many_lines)] // one batch, each refusal at the step that finds it
async fn blobs(
    State(assets): State<Assets>,
    headers: HeaderMap,
    Path(scan_id): Path<String>,
    body: Bytes,
) -> Response {
    let correlation = mint_correlation_id();
    let lease = match worker_lease(&assets, &headers, &scan_id, &correlation) {
        Ok(lease) => lease,
        Err(response) => return response,
    };
    let Some(shas) = shas_of(&body) else {
        return refuse(
            StatusCode::BAD_REQUEST,
            "SCAN_REQUEST_INVALID",
            "Name 1 to 100 distinct blob ids as shas.",
            &correlation,
        );
    };
    let judge = |issuer: Arc<str>| {
        move |step: &Step| verdict(step, Stage::PreAction, Action::ReadContent, &issuer)
    };
    let file_limit = u64::try_from(FILE_LIMIT_BYTES).unwrap_or(u64::MAX);
    let (step, reserved) = match assets
        .store
        .reserve_blobs(
            &scan_id,
            &lease,
            LEASE_SECONDS,
            &shas,
            file_limit,
            BATCH_BYTES,
            judge(assets.issuer.clone()),
            &correlation,
        )
        .await
    {
        Ok(Ok((step, Verdict::Go, Some(Batch::Reserved(reserved))))) => (step, reserved),
        Ok(Ok((_, Verdict::Go, Some(Batch::TooMuch)))) => {
            return refuse(
                StatusCode::PAYLOAD_TOO_LARGE,
                "SCAN_BATCH_TOO_LARGE",
                "Ask for fewer bytes in one batch.",
                &correlation,
            );
        }
        Ok(Ok((_, Verdict::Stop(_, reason), _))) => return stopped(reason, &correlation),
        Ok(Ok((_, Verdict::Go, None)) | Err(_)) => return lapsed(&correlation),
        Err(_) => return unavailable(&correlation),
    };
    let granted: Vec<String> = shas
        .iter()
        .zip(&reserved)
        .filter(|(_, reserve)| **reserve == Reserve::Granted)
        .map(|(sha, _)| sha.clone())
        .collect();
    let mut answers: Vec<Option<Result<Vec<u8>, ProviderFailure>>> = vec![None; granted.len()];
    if !granted.is_empty() {
        let Some(found) = step.authority.as_ref() else {
            return lapsed(&correlation);
        };
        let credential = async {
            let pin = pin_of(&assets, found, &step.commit_sha)?;
            let token = assets
                .repository_token(&step.workspace_id, pin.identity(), found.current_epoch)
                .await?;
            Ok::<_, ProviderFailure>((pin, token))
        };
        match credential.await {
            Ok((pin, token)) => {
                let mut asked = granted.iter().enumerate();
                let mut running = tokio::task::JoinSet::new();
                loop {
                    while running.len() < BATCH_FETCHES {
                        let Some((at, sha)) = asked.next() else { break };
                        let (github, token, pin, name, sha) = (
                            assets.github.clone(),
                            token.clone(),
                            pin.clone(),
                            found.full_name.clone(),
                            sha.clone(),
                        );
                        running.spawn(async move {
                            let answer = github
                                .read_blob(&token, &pin, &name, &sha, FILE_LIMIT_BYTES)
                                .await;
                            (at, answer)
                        });
                    }
                    let Some(done) = running.join_next().await else {
                        break;
                    };
                    if let Some((slot, answer)) = done
                        .ok()
                        .and_then(|(at, answer)| Some((answers.get_mut(at)?, answer)))
                    {
                        *slot = Some(answer);
                    }
                }
            }
            Err(error) => answers.fill(Some(Err(error))),
        }
    }
    let mut texts = Vec::with_capacity(granted.len());
    let mut delivered = Vec::with_capacity(granted.len());
    let mut refusal = None;
    for (sha, answer) in granted.iter().zip(answers) {
        let (delivery, text) = match answer.unwrap_or(Err(ProviderFailure::Unavailable)) {
            Ok(bytes) => match String::from_utf8(bytes) {
                Ok(text) => (
                    Delivered::Text(
                        u64::try_from(text.len()).unwrap_or(u64::MAX),
                        lines_of(&text),
                    ),
                    Some(text),
                ),
                Err(_) => (Delivered::NotText, None),
            },
            Err(ProviderFailure::TooLarge) => (Delivered::TooLarge, None),
            Err(error) => {
                if refuses_all(error) {
                    refusal = Some(error);
                }
                (Delivered::Unavailable, None)
            }
        };
        delivered.push((sha.clone(), delivery));
        texts.push(text);
    }
    let released = if delivered.is_empty() {
        Ok(Ok((step, Verdict::Go, Vec::new())))
    } else {
        assets
            .store
            .release_blobs(
                &scan_id,
                &lease,
                LEASE_SECONDS,
                &delivered,
                judge(assets.issuer.clone()),
                &correlation,
            )
            .await
    };
    let released = match released {
        Ok(Ok((_, Verdict::Go, released))) => released,
        Ok(Ok((_, Verdict::Stop(_, reason), _))) => return stopped(reason, &correlation),
        Ok(Err(_)) => return lapsed(&correlation),
        Err(_) => return unavailable(&correlation),
    };
    if let Some(error) = refusal {
        return provider_failure(error, &correlation);
    }
    let given_texts: Vec<(&str, &str)> = delivered
        .iter()
        .zip(&texts)
        .zip(&released)
        .filter(|(_, released)| **released)
        .filter_map(|(((sha, _), text), _)| Some((sha.as_str(), text.as_deref()?)))
        .collect();
    if keep_declared(&assets, &scan_id, &lease, &given_texts)
        .await
        .is_err()
    {
        return unavailable(&correlation);
    }
    let mut given = delivered.iter().zip(texts).zip(released);
    let answered: Vec<Value> = shas
        .iter()
        .zip(&reserved)
        .map(|(sha, reserve)| {
            if *reserve == Reserve::TooLarge {
                return json!({ "sha": sha, "tooLarge": true });
            }
            match given.next() {
                Some((((_, _), Some(text)), true)) => json!({ "sha": sha, "text": text }),
                Some((((_, Delivered::NotText), _), _)) => json!({ "sha": sha, "binary": true }),
                Some((((_, Delivered::TooLarge), _), _)) => json!({ "sha": sha, "tooLarge": true }),
                // GitHub's failure, bytes that are not the blob, or text of another size than listed.
                _ => json!({ "sha": sha, "unavailable": true }),
            }
        })
        .collect();
    finish(
        Json(json!({ "blobs": answered })).into_response(),
        &correlation,
    )
}

/// The trace's own ledger (T1), when a coverage carries one: files traced, by
/// language, and files cut, truncated or failed on, exactly these counts and
/// each one whole and bounded by `small`.
fn analysis_holds(analysis: &Value, small: &dyn Fn(&Value) -> bool) -> bool {
    analysis.as_object().is_some_and(|fields| {
        fields.len() == 4
            && ["cut", "truncated", "failed"]
                .into_iter()
                .all(|key| fields.get(key).is_some_and(small))
            && fields
                .get("traced")
                .and_then(Value::as_object)
                .is_some_and(|traced| {
                    traced.len() == TRACED_LANGUAGES.len()
                        && TRACED_LANGUAGES
                            .iter()
                            .all(|language| traced.get(*language).is_some_and(small))
                })
    })
}

/// What the credential pass counts (ADR-120): files it searched, files whose
/// search was cut, credentials waived in the source, credentials in test
/// files, and the key files it read beyond the engine's selection and did not.
const SECRET_COUNTS: [&str; 6] = [
    "read",
    "truncated",
    "waived",
    "inTestPaths",
    "keyFiles",
    "keyFilesNotRead",
];

/// The credential pass's account: the scheme its fingerprints are made under
/// (`xs1:<key>:r<detectors>:e<engine>:p<pass>`) and exactly its counts.
fn secrets_hold(secrets: &Value, small: &impl Fn(&Value) -> bool) -> bool {
    let version = |text: Option<&str>, mark: char| {
        text.and_then(|text| text.strip_prefix(mark))
            .is_some_and(|n| (1..=4).contains(&n.len()) && n.bytes().all(|b| b.is_ascii_digit()))
    };
    let scheme = |text: &str| {
        let mut parts = text.split(':');
        parts.next() == Some("xs1")
            && parts.next().is_some_and(|key| {
                key.len() == 8 && key.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
            })
            && version(parts.next(), 'r')
            && version(parts.next(), 'e')
            && version(parts.next(), 'p')
            && parts.next().is_none()
    };
    secrets.as_object().is_some_and(|fields| {
        fields.len() == SECRET_COUNTS.len().saturating_add(1)
            && fields
                .get("scheme")
                .and_then(Value::as_str)
                .is_some_and(scheme)
            && SECRET_COUNTS
                .iter()
                .all(|key| fields.get(*key).is_some_and(small))
    })
}

/// Whether what a publication says of credentials was made under this
/// deployment's key: its account names that key, and a finding is marked as
/// one only beside such an account.
fn keyed(assets: &Assets, coverage: &Value, findings: &[Finding]) -> bool {
    let scheme = coverage
        .get("secrets")
        .and_then(|secrets| secrets.get("scheme"))
        .and_then(Value::as_str);
    match (&assets.scan_secrets, scheme) {
        (Some(secrets), Some(scheme)) => scheme.starts_with(&format!("xs1:{}:", secrets.id())),
        (None, Some(_)) => false,
        (_, None) => findings
            .iter()
            .filter_map(|finding| finding.evidence.as_ref())
            .all(|evidence| evidence.secret.is_none()),
    }
}

/// The fields a coverage may hold: what is stored is what was checked.
const COVERAGE_KEYS: [&str; 16] = [
    "filesInTree",
    "eligible",
    "read",
    "unreadable",
    "skipped",
    "treeTruncated",
    "complete",
    "limits",
    "inventoryComplete",
    "policy",
    "classes",
    "ineligible",
    "analysis",
    "sla",
    "secrets",
    "waived",
];

/// An SLA clock: exactly the three severities, each a whole number of days
/// from 1 to 365, and whose days they are: the repository's audit policy
/// file, or the defaults for a file that could not be read or none at all
/// (a worker from before the source was kept sends the file's days alone).
fn sla_holds(sla: &Value) -> bool {
    sla.as_object().is_some_and(|days| {
        let source = days.get("source");
        days.len() == if source.is_some() { 4 } else { 3 }
            && source.is_none_or(|source| {
                matches!(source.as_str(), Some("repository" | "invalid" | "default"))
            })
            && ["critical", "serious", "warning"]
                .into_iter()
                .all(|severity| {
                    days.get(severity)
                        .and_then(Value::as_u64)
                        .is_some_and(|n| (1..=365).contains(&n))
                })
    })
}

/// A worker's coverage, well formed: its counts whole and bounded, its flags
/// true or false, its skipped reasons and limits short names (an `analysis_`
/// limit one of the store's `ANALYSIS_LIMITS`), and its trace ledger, if it
/// has one, exactly the counts it may hold. What it claims is then held to
/// the broker's own records in the store.
fn coverage_holds(coverage: &Value) -> bool {
    let count = |key: &str| {
        coverage
            .get(key)
            .and_then(Value::as_u64)
            .is_some_and(|n| n <= 10_000_000)
    };
    let flag = |key: &str| coverage.get(key).is_some_and(Value::is_boolean);
    let name = |text: &str| {
        (1..=64).contains(&text.len())
            && text
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
    };
    let skipped = coverage
        .get("skipped")
        .and_then(Value::as_object)
        .is_some_and(|reasons| {
            reasons.len() <= 64
                && reasons
                    .iter()
                    .all(|(reason, n)| name(reason) && n.as_u64().is_some_and(|n| n <= 10_000_000))
        });
    let limit = |text: &str| {
        name(text) && (!text.starts_with("analysis_") || ANALYSIS_LIMITS.contains(&text))
    };
    let limits = coverage
        .get("limits")
        .and_then(Value::as_array)
        .is_some_and(|limits| {
            limits.len() <= 64 && limits.iter().all(|one| one.as_str().is_some_and(limit))
        });
    // Coverage by class (NX-6): the policy it is counted under, each
    // eligible class's files in the tree and released, and how many paths
    // are not eligible and why. Optional, all three together.
    let small = |value: &Value| value.as_u64().is_some_and(|n| n <= 10_000_000);
    let policy = coverage.get("policy").map(|policy| {
        policy.as_object().is_some_and(|fields| {
            fields.len() == 2
                && fields.get("name").and_then(Value::as_str) == Some("uranus-selection")
                && fields
                    .get("ruleset")
                    .and_then(Value::as_str)
                    .is_some_and(is_digest)
        })
    });
    let classes = coverage.get("classes").map(|classes| {
        classes.as_object().is_some_and(|classes| {
            classes.len() <= 16
                && classes.iter().all(|(class, counts)| {
                    name(class)
                        && counts.as_object().is_some_and(|counts| {
                            counts.len() == 2
                                && counts.get("inTree").is_some_and(small)
                                && counts.get("released").is_some_and(small)
                                && counts.get("released").and_then(Value::as_u64)
                                    <= counts.get("inTree").and_then(Value::as_u64)
                        })
                })
        })
    });
    let ineligible = coverage.get("ineligible").map(|reasons| {
        reasons.as_object().is_some_and(|reasons| {
            reasons.len() <= 16 && reasons.iter().all(|(reason, n)| name(reason) && small(n))
        })
    });
    // The trace's own ledger (T1): files traced, by language, and files cut,
    // truncated or failed on. Optional; exactly these counts when present.
    let analysis = coverage
        .get("analysis")
        .is_none_or(|analysis| analysis_holds(analysis, &small));
    // The repository's own SLA clock (Kepler). Optional.
    let sla = coverage.get("sla").is_none_or(sla_holds);
    // The credential pass's account (ADR-120). Optional.
    let secrets = coverage
        .get("secrets")
        .is_none_or(|secrets| secrets_hold(secrets, &small));
    let by_class = match (policy, classes, ineligible) {
        (None, None, None) => true,
        (Some(policy), Some(classes), Some(ineligible)) => policy && classes && ineligible,
        _ => false,
    };
    // Nothing else: what is stored is what was checked.
    let known = coverage.as_object().is_some_and(|fields| {
        fields
            .keys()
            .all(|key| COVERAGE_KEYS.contains(&key.as_str()))
    });
    coverage.is_object()
        && known
        && ["filesInTree", "eligible", "read", "unreadable"]
            .into_iter()
            .all(count)
        && flag("treeTruncated")
        && flag("complete")
        // Whether every manifest is in the inventory (ADR-125). Optional.
        && coverage.get("inventoryComplete").is_none_or(Value::is_boolean)
        // That what the repository waives is among the findings (ADR-130). Optional.
        && coverage.get("waived").is_none_or(|said| said == "listed")
        && skipped
        && limits
        && by_class
        && analysis
        && sla
        && secrets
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
        && finding.evidence.as_ref().is_none_or(|evidence| {
            evidence.holds()
                && evidence_fits(evidence)
                && (evidence.secret.is_none() || names_a_credential(finding))
        })
        && advisories_hold(finding)
}

/// Whether a finding that carries a credential's mark is one: of the
/// credential rule, named by a keyed fingerprint (`xs1-` and 64 lower-case
/// hexadecimal characters), and in a file, to whose lines the store holds it.
fn names_a_credential(finding: &Finding) -> bool {
    finding.rule_id == "SCR-001"
        && finding.path.is_some()
        && finding
            .finding_id
            .strip_prefix("xs1-")
            .is_some_and(|print| {
                print.len() == 64
                    && print
                        .bytes()
                        .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
            })
}

/// The most advisories a finding names: as many as the engine lists.
const MAX_ADVISORIES: usize = 6;

/// A finding's advisory claims: none, or at most six on a rule that names
/// advisories, about the package version its evidence names, each id once
/// and each id and CVE in 044's grammar. What they are worth is the store's
/// to decide at publication, against the scan's own lookups.
fn advisories_hold(finding: &Finding) -> bool {
    let claims = &finding.advisories;
    let named = finding
        .evidence
        .as_ref()
        .and_then(|evidence| evidence.subject.as_ref())
        .is_some_and(|s| s.ecosystem.is_some() && s.package.is_some() && s.version.is_some());
    claims.is_empty()
        || (ADVISORY_RULES.contains(&finding.rule_id.as_str())
            && named
            && claims.len() <= MAX_ADVISORIES
            && claims.iter().enumerate().all(|(at, claim)| {
                is_advisory_id(&claim.id)
                    && claim.cve.as_deref().is_none_or(is_cve)
                    && claims.iter().take(at).all(|earlier| earlier.id != claim.id)
            }))
}

/// The most evidence one finding carries, as PostgreSQL writes jsonb as
/// text (041: `octet_length(evidence::text) <= 16384`).
const EVIDENCE_TEXT_MAX: usize = 16_384;

/// Whether the evidence fits the database's bound. jsonb's text is compact
/// JSON with a space after each colon and each comma between members, so
/// that is added to serde's compact length.
fn evidence_fits(evidence: &Evidence) -> bool {
    fn spaces(value: &Value) -> usize {
        match value {
            Value::Object(members) => members.values().map(spaces).fold(
                members.len().saturating_mul(2).saturating_sub(1),
                usize::saturating_add,
            ),
            Value::Array(items) => items
                .iter()
                .map(spaces)
                .fold(items.len().saturating_sub(1), usize::saturating_add),
            _ => 0,
        }
    }
    serde_json::to_value(evidence)
        .ok()
        .and_then(|value| {
            serde_json::to_string(&value)
                .ok()
                .map(|text| text.len().saturating_add(spaces(&value)))
        })
        .is_some_and(|length| length <= EVIDENCE_TEXT_MAX)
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
    let ruleset = document
        .get("engine")
        .and_then(|engine| engine.get("ruleset"))
        .and_then(Value::as_str)
        .filter(|digest| is_digest(digest))
        .map(str::to_owned);
    let findings = document
        .get("findings")
        .cloned()
        .and_then(|value| serde_json::from_value::<Vec<Finding>>(value).ok());
    let coverage = document
        .get("coverage")
        .filter(|value| coverage_holds(value))
        .cloned();
    let (Some(findings), Some(coverage), Some(ruleset)) = (findings, coverage, ruleset) else {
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
        || !keyed(&assets, &coverage, &findings)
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
        .publish_scan(
            &scan_id,
            &lease,
            &ruleset,
            findings,
            coverage,
            judge,
            &correlation,
        )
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

/// One component as 044 keeps it: an ecosystem of the eight, a name and a
/// version of printable ASCII (a version may hold inner spaces, a range's),
/// a package URL or none, how the version was known, and the path of the
/// file that named it, without control characters.
fn component_holds(component: &Component) -> bool {
    let printable = |value: &str, max: usize| {
        (1..=max).contains(&value.len()) && value.bytes().all(|b| (b'!'..=b'~').contains(&b))
    };
    let version = component.version.as_bytes();
    matches!(
        component.ecosystem.as_str(),
        "npm" | "pypi" | "go" | "maven" | "packagist" | "rubygems" | "cargo" | "nuget"
    ) && printable(&component.name, 256)
        && (1..=128).contains(&version.len())
        && version.iter().all(|b| (b' '..=b'~').contains(b))
        && version.first() != Some(&b' ')
        && version.last() != Some(&b' ')
        && component.purl.as_deref().is_none_or(|purl| {
            purl.strip_prefix("pkg:")
                .is_some_and(|rest| printable(rest, 600))
        })
        && matches!(component.source.as_str(), "lock" | "pin" | "range")
        && (1..=4096).contains(&component.path.len())
        && !component.path.chars().any(char::is_control)
}

/// The inventory a worker publishes, before the publication: `listed`, how
/// many components the engine counted, and the components kept, in order.
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Inventory {
    listed: u64,
    components: Vec<Component>,
}

/// A worker's component inventory (ADR-114 §1), held to its lease and judged
/// as a publication is; the store keeps it only if every path it names is a
/// file the broker released to this attempt, once per attempt.
async fn components(
    State(assets): State<Assets>,
    headers: HeaderMap,
    Path(scan_id): Path<String>,
    body: Bytes,
) -> Response {
    let correlation = mint_correlation_id();
    let lease = match worker_lease(&assets, &headers, &scan_id, &correlation) {
        Ok(lease) => lease,
        Err(response) => return response,
    };
    let inventory = serde_json::from_slice::<Inventory>(&body)
        .ok()
        .filter(|inventory| {
            inventory.listed <= LISTED_MAX
                && inventory.components.len() <= MAX_COMPONENTS
                && u64::try_from(inventory.components.len())
                    .is_ok_and(|kept| kept <= inventory.listed)
                && inventory.components.iter().all(component_holds)
        });
    let Some(Inventory { listed, components }) = inventory else {
        return refuse(
            StatusCode::BAD_REQUEST,
            "SCAN_COMPONENTS_INVALID",
            "The component inventory is malformed.",
            &correlation,
        );
    };
    let issuer = assets.issuer.to_string();
    let judge = move |step: &Step| verdict(step, Stage::PrePublication, Action::Publish, &issuer);
    match assets
        .store
        .publish_components(
            &scan_id,
            &lease,
            LEASE_SECONDS,
            u32::try_from(listed).unwrap_or(u32::MAX),
            components,
            judge,
            &correlation,
        )
        .await
    {
        Ok(Ok(Inventoried::Kept)) => {
            finish(Json(json!({ "kept": true })).into_response(), &correlation)
        }
        Ok(Ok(Inventoried::Refused(reason))) => finish(
            (
                StatusCode::UNPROCESSABLE_ENTITY,
                Json(json!({ "code": "SCAN_COMPONENTS_REFUSED", "reason": reason })),
            )
                .into_response(),
            &correlation,
        ),
        Ok(Ok(Inventoried::Stopped(reason))) => stopped(reason, &correlation),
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
        )
        .route(&format!("{PREFIX}/findings"), get(list_findings))
        .route(
            &format!("{PREFIX}/assets/{{asset_id}}/findings/{{finding_id}}/decisions"),
            get(list_decisions)
                .post(decide)
                .layer(DefaultBodyLimit::max(8192)),
        );
    if assets.worker_digest.is_some() {
        router = router
            .route(
                &format!("{WORKER_PREFIX}/claim"),
                post(claim).layer(DefaultBodyLimit::max(4096)),
            )
            .route(
                &format!("{WORKER_PREFIX}/{{scan_id}}/heartbeat"),
                post(heartbeat).layer(DefaultBodyLimit::max(HEARTBEAT_LIMIT_BYTES)),
            )
            .route(&format!("{WORKER_PREFIX}/{{scan_id}}/tree"), get(tree))
            .route(
                &format!("{WORKER_PREFIX}/{{scan_id}}/blob/{{sha}}"),
                get(blob),
            )
            .route(
                &format!("{WORKER_PREFIX}/{{scan_id}}/blobs"),
                post(blobs).layer(DefaultBodyLimit::max(BATCH_REQUEST_LIMIT_BYTES)),
            )
            .route(
                &format!("{WORKER_PREFIX}/{{scan_id}}/components"),
                post(components).layer(DefaultBodyLimit::max(COMPONENTS_LIMIT_BYTES)),
            )
            .route(
                &format!("{WORKER_PREFIX}/{{scan_id}}/lookups"),
                post(crate::lookups::lookups)
                    .layer(DefaultBodyLimit::max(crate::lookups::LOOKUP_LIMIT_BYTES)),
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

#[cfg(test)]
mod tests {
    use super::*;

    fn set(value: &mut Value, key: &str, field: Value) {
        if let Some(fields) = value.as_object_mut() {
            fields.insert(key.to_owned(), field);
        }
    }

    fn evidence(value: Value) -> Option<Evidence> {
        serde_json::from_value(value).ok()
    }

    #[test]
    fn a_heartbeat_says_one_of_four_stages_and_bounded_counts() {
        for body in [
            "",
            r#"{"stage":"reading"}"#,
            r#"{"stage":"reading","done":0,"total":600}"#,
            r#"{"stage":"reading","done":600,"total":600}"#,
            r#"{"stage":"analysing"}"#,
            r#"{"stage":"scanning","done":2,"total":4}"#,
            r#"{"stage":"publishing"}"#,
            r#"{"stage":"reading","done":1000000,"total":1000000}"#,
        ] {
            assert!(progress_of(body.as_bytes()).is_ok(), "{body} holds");
        }
        for body in [
            "null",
            "[]",
            r#""reading""#,
            "{}",
            r#"{"stage":"Reading"}"#,
            r#"{"stage":"resolving"}"#,
            r#"{"stage":"reading","path":"src/app.js"}"#,
            r#"{"stage":"reading","done":5}"#,
            r#"{"stage":"reading","total":5}"#,
            r#"{"stage":"reading","done":6,"total":5}"#,
            r#"{"stage":"reading","done":-1,"total":5}"#,
            r#"{"stage":"reading","done":1.5,"total":5}"#,
            r#"{"stage":"reading","done":"1","total":"5"}"#,
            r#"{"stage":"reading","done":0,"total":1000001}"#,
            "{\"stage\":\"reading\"",
        ] {
            assert!(progress_of(body.as_bytes()).is_err(), "{body} is refused");
        }
        assert_eq!(progress_of(b""), Ok(None), "an empty body says nothing");
        assert_eq!(
            progress_of(br#"{"stage":"scanning","done":2,"total":4}"#),
            Ok(Some(Progress {
                stage: "scanning",
                counted: Some(Counted { done: 2, total: 4 })
            }))
        );
    }

    #[test]
    fn a_decision_day_is_a_day_of_the_calendar() {
        for day in ["2027-01-31", "2028-02-29", "2000-02-29", "2027-12-31"] {
            assert!(is_day(day), "{day} is a day");
        }
        for day in [
            "2027-02-29",
            "1900-02-29",
            "2027-02-30",
            "2027-04-31",
            "2027-13-01",
            "2027-00-10",
            "2027-01-00",
            "0000-01-01",
            "2027-1-01",
            "2027/01/01",
            "",
        ] {
            assert!(!is_day(day), "{day} is not a day");
        }
    }

    #[test]
    fn lines_are_counted_as_the_engine_numbers_them() {
        assert_eq!(lines_of(""), 1);
        assert_eq!(lines_of("a\nb\nc"), 3);
        assert_eq!(
            lines_of("a\n"),
            2,
            "a final newline opens a last, empty line"
        );
        assert_eq!(lines_of("a\r\nb\r\nc"), 3, "CRLF is one break");
        assert_eq!(lines_of("a\rb\rc"), 3, "a lone CR is a break");
        assert_eq!(
            lines_of("a\u{2028}b\u{2029}c"),
            3,
            "the Unicode line and paragraph separators are breaks"
        );
        assert_eq!(
            lines_of("a\u{85}b\u{b}c\u{c}d"),
            1,
            "NEL, VT and FF are not"
        );
    }

    #[test]
    fn evidence_larger_than_the_database_holds_is_refused_here() {
        let step = |n: usize| json!({ "path": format!("src/{}/f.js", "d".repeat(n)), "line": 1, "role": "propagation", "note": "x" });
        let traced = |n: usize| {
            evidence(
                json!({ "v": 1, "kind": "traced", "trace": (0..32).map(|_| step(n)).collect::<Vec<_>>() }),
            )
        };
        assert!(
            traced(10).is_some_and(|e| e.holds() && evidence_fits(&e)),
            "small evidence fits"
        );
        let large = traced(600);
        assert!(
            large.as_ref().is_some_and(Evidence::holds),
            "each step is within its own bounds"
        );
        assert!(
            large.is_some_and(|e| !evidence_fits(&e)),
            "but together they pass the database's bound"
        );
    }

    #[test]
    fn evidence_is_held_to_its_shape_and_bounds() {
        let good = json!({
            "v": 1, "kind": "traced",
            "trace": [{ "path": "src/a.js", "line": 4, "role": "entrypoint", "note": "a route parameter enters here" }],
            "reach": { "method": "GET", "route": "/run", "auth": "open", "framework": "express" },
            "origin": "route parameter",
            "standards": { "cwe": "CWE-78", "cweName": "OS Command Injection", "owasp": "A05:2025", "owaspName": "Injection", "top25": 7 },
            "subject": { "package": "express", "version": "4.17.1", "direct": true }
        });
        assert!(evidence(good.clone()).is_some_and(|e| e.holds()));
        let with = |key: &str, value: Value| {
            let mut changed = good.clone();
            set(&mut changed, key, value);
            evidence(changed).is_some_and(|e| e.holds())
        };
        assert!(!with("v", json!(2)), "another version");
        assert!(!with("kind", json!("guess")), "an unknown kind");
        assert!(
            !with(
                "trace",
                json!([{ "path": "a", "line": 0, "role": "sink", "note": "" }])
            ),
            "line zero"
        );
        assert!(
            !with(
                "trace",
                json!([{ "path": "a", "line": 1, "role": "source", "note": "" }])
            ),
            "an unknown role"
        );
        assert!(
            !with(
                "trace",
                json!([{ "path": "a", "line": 1, "role": "sink", "note": "x\ny" }])
            ),
            "a control character"
        );
        assert!(
            !with(
                "trace",
                Value::Array(vec![
                    json!({ "path": "a", "line": 1, "role": "sink", "note": "" });
                    33
                ])
            ),
            "too many steps"
        );
        assert!(
            !with(
                "reach",
                json!({ "method": "GET", "route": null, "auth": "maybe", "framework": null })
            ),
            "an unknown guard"
        );
        assert!(
            !with(
                "standards",
                json!({ "cwe": "78", "cweName": null, "owasp": null, "owaspName": null, "top25": null })
            ),
            "a CWE without its prefix"
        );
        assert!(
            !with(
                "standards",
                json!({ "cwe": "CWE-78", "cweName": null, "owasp": "A5:2025", "owaspName": null, "top25": null })
            ),
            "an OWASP id out of notation"
        );
        assert!(
            !with(
                "standards",
                json!({ "cwe": "CWE-78", "cweName": null, "owasp": null, "owaspName": null, "top25": 26 })
            ),
            "a rank past 25"
        );
        assert!(
            !with("blocker", json!("x".repeat(601))),
            "a blocker past its bound"
        );
        assert!(with("waived", json!("source")) && with("waived", json!("policy")));
        assert!(
            !with("waived", json!("a demo")) && !with("waived", json!(true)),
            "by whom it was waived, and never in whose words"
        );
        assert!(
            evidence(json!({ "v": 1, "kind": "fact", "value": "secret" })).is_none(),
            "an unknown field is refused"
        );
        assert!(
            evidence(json!({ "v": 1, "kind": "fact", "subject": { "token": "x" } })).is_none(),
            "an unknown subject field is refused"
        );
    }

    #[test]
    fn advisories_are_claimed_only_by_a_dependency_finding_of_its_package_version() {
        let good = json!({
            "findingId": "f-1", "ruleId": "DEP-003", "category": "dependencies", "severity": "serious",
            "verdict": "vulnerable", "title": "lodash 4.17.20 has known advisories", "why": "", "fix": "",
            "path": "package-lock.json", "line": 3,
            "evidence": { "v": 1, "kind": "fact", "subject": { "package": "lodash", "version": "4.17.20", "ecosystem": "npm" } },
            "advisories": [{ "id": "GHSA-35jh-r3h4-6jhm", "cve": "CVE-2021-23337" }, { "id": "MAL-2024-1", "cve": null }]
        });
        let holds = |value: Value| {
            serde_json::from_value::<Finding>(value).is_ok_and(|finding| finding_holds(&finding))
        };
        let with = |key: &str, field: Value| {
            let mut changed = good.clone();
            set(&mut changed, key, field);
            holds(changed)
        };
        let claims = |ids: Vec<Value>| with("advisories", Value::Array(ids));
        assert!(
            holds(good.clone()),
            "claims of a package version's advisories"
        );
        for rule in ["DEP-005", "DEP-006"] {
            assert!(with("ruleId", json!(rule)), "{rule} names advisories too");
        }
        for rule in ["DEP-001", "DEP-004", "SEC-001"] {
            assert!(!with("ruleId", json!(rule)), "{rule} names none");
        }
        let mut unclaimed = good.clone();
        set(&mut unclaimed, "ruleId", json!("SEC-001"));
        set(&mut unclaimed, "advisories", json!([]));
        assert!(
            holds(unclaimed),
            "a finding that claims none holds on any rule"
        );
        assert!(
            !with("evidence", Value::Null),
            "no evidence, no package version"
        );
        assert!(
            !with(
                "evidence",
                json!({ "v": 1, "kind": "fact", "subject": { "package": "lodash", "ecosystem": "npm" } })
            ),
            "a subject without its version"
        );
        let id = |n: usize| json!({ "id": format!("GHSA-0000-0000-000{n}"), "cve": null });
        assert!(claims((0..6).map(id).collect()), "six");
        assert!(!claims((0..7).map(id).collect()), "seven");
        assert!(!claims(vec![id(1), id(1)]), "an id twice");
        for (bad, why) in [
            (json!({ "id": "GH", "cve": null }), "too short"),
            (
                json!({ "id": "1GHSA-xxxx", "cve": null }),
                "not a letter first",
            ),
            (json!({ "id": "GHSA xxxx", "cve": null }), "a space"),
            (
                json!({ "id": "GHSA-35jh-r3h4-6jhm", "cve": "CVE-21-1" }),
                "a CVE out of notation",
            ),
            (
                json!({ "id": "GHSA-35jh-r3h4-6jhm", "cve": "cve-2021-23337" }),
                "a CVE in lower case",
            ),
            (
                json!({ "id": "GHSA-35jh-r3h4-6jhm", "severity": "high" }),
                "an unknown field",
            ),
        ] {
            assert!(!claims(vec![bad]), "{why}");
        }
        assert!(
            serde_json::from_value::<Finding>(good)
                .is_ok_and(|finding| finding.advisory_binding.is_none()),
            "the binding is never the worker's to say"
        );
    }

    #[test]
    fn coverage_by_class_comes_whole_or_not_at_all() {
        let base = json!({
            "filesInTree": 3, "eligible": 2, "read": 1, "unreadable": 0, "skipped": {},
            "treeTruncated": false, "complete": false, "limits": []
        });
        assert!(coverage_holds(&base));
        let digest = "a".repeat(64);
        let mut classed = base.clone();
        set(
            &mut classed,
            "policy",
            json!({ "name": "uranus-selection", "ruleset": digest }),
        );
        set(
            &mut classed,
            "classes",
            json!({ "application_source": { "inTree": 2, "released": 1 } }),
        );
        set(&mut classed, "ineligible", json!({ "excluded": 1 }));
        assert!(coverage_holds(&classed));
        let mut partial = classed.clone();
        partial
            .as_object_mut()
            .map(|fields| fields.remove("ineligible"));
        assert!(!coverage_holds(&partial), "classes without the rest");
        let mut more = classed.clone();
        set(
            &mut more,
            "classes",
            json!({ "application_source": { "inTree": 1, "released": 2 } }),
        );
        assert!(!coverage_holds(&more), "more released than in the tree");
        let mut other = classed.clone();
        set(
            &mut other,
            "policy",
            json!({ "name": "mine", "ruleset": digest }),
        );
        assert!(!coverage_holds(&other), "another policy");
        let mut extra = base.clone();
        set(&mut extra, "broker", json!({ "filesReleased": 99 }));
        assert!(
            !coverage_holds(&extra),
            "the broker's record is the broker's to write"
        );
        for (said, holds) in [(json!(true), true), (json!(false), true), (json!(1), false)] {
            let mut inventoried = base.clone();
            set(&mut inventoried, "inventoryComplete", said.clone());
            assert_eq!(coverage_holds(&inventoried), holds, "{said}");
        }
        for (said, holds) in [
            (json!("listed"), true),
            (json!("left out"), false),
            (json!(true), false),
        ] {
            let mut waived = base.clone();
            set(&mut waived, "waived", said.clone());
            assert_eq!(coverage_holds(&waived), holds, "{said}");
        }
    }

    #[test]
    fn an_sla_clock_is_three_severities_of_1_to_365_days() {
        let base = json!({
            "filesInTree": 3, "eligible": 2, "read": 2, "unreadable": 0, "skipped": {},
            "treeTruncated": false, "complete": true, "limits": []
        });
        let with = |sla: Value| {
            let mut coverage = base.clone();
            set(&mut coverage, "sla", sla);
            coverage_holds(&coverage)
        };
        assert!(with(json!({ "critical": 7, "serious": 30, "warning": 90 })));
        assert!(with(
            json!({ "critical": 1, "serious": 365, "warning": 365 })
        ));
        for source in ["repository", "invalid", "default"] {
            assert!(with(
                json!({ "critical": 7, "serious": 30, "warning": 90, "source": source })
            ));
        }
        for wrong in [
            json!({ "critical": 7, "serious": 30, "warning": 90, "source": "base" }),
            json!({ "critical": 7, "serious": 30, "warning": 90, "source": null }),
            json!({ "critical": 7, "serious": 30, "source": "default" }),
            json!({ "critical": 0, "serious": 30, "warning": 90 }),
            json!({ "critical": 7, "serious": 366, "warning": 90 }),
            json!({ "critical": 7.5, "serious": 30, "warning": 90 }),
            json!({ "critical": -7, "serious": 30, "warning": 90 }),
            json!({ "critical": "7", "serious": 30, "warning": 90 }),
            json!({ "critical": 7, "serious": 30 }),
            json!({ "critical": 7, "serious": 30, "warning": 90, "high": 30 }),
            json!({ "critical": 7, "high": 30, "warning": 90 }),
            json!([7, 30, 90]),
            json!(null),
        ] {
            assert!(!with(wrong.clone()), "{wrong}");
        }
    }

    #[test]
    fn a_cut_trace_is_named_by_a_known_limit_and_counted_whole() {
        let base = json!({
            "filesInTree": 3, "eligible": 2, "read": 2, "unreadable": 0, "skipped": {},
            "treeTruncated": false, "complete": false, "limits": []
        });
        let traced = json!({ "javascript": 1, "python": 0, "go": 0, "java": 0, "php": 0 });
        let ledger = json!({ "traced": traced, "cut": 1, "truncated": 0, "failed": 0 });
        for limit in ANALYSIS_LIMITS {
            let mut cut = base.clone();
            set(
                &mut cut,
                "limits",
                json!([limit, "dependency_advisories_not_checked"]),
            );
            set(&mut cut, "analysis", ledger.clone());
            assert!(coverage_holds(&cut), "{limit}");
        }
        let mut unknown = base.clone();
        set(&mut unknown, "limits", json!(["analysis_cpu_limit"]));
        assert!(!coverage_holds(&unknown), "an analysis limit nobody named");
        let mut other = base.clone();
        set(&mut other, "limits", json!(["skipped_time_budget"]));
        assert!(coverage_holds(&other), "other limits are names, as before");
        for (why, wrong) in [
            (
                "a count missing",
                json!({ "traced": traced, "cut": 1, "truncated": 0 }),
            ),
            (
                "a field more",
                json!({ "traced": traced, "cut": 1, "truncated": 0, "failed": 0, "deep": 2 }),
            ),
            (
                "a language more",
                json!({ "traced": { "javascript": 1, "python": 0, "go": 0, "java": 0, "php": 0, "rust": 1 }, "cut": 1, "truncated": 0, "failed": 0 }),
            ),
            (
                "a language missing",
                json!({ "traced": { "javascript": 1 }, "cut": 1, "truncated": 0, "failed": 0 }),
            ),
            (
                "not a count",
                json!({ "traced": traced, "cut": -1, "truncated": 0, "failed": 0 }),
            ),
            (
                "past the bound",
                json!({ "traced": traced, "cut": 10_000_001, "truncated": 0, "failed": 0 }),
            ),
        ] {
            let mut claim = base.clone();
            set(&mut claim, "analysis", wrong);
            assert!(!coverage_holds(&claim), "{why}");
        }
    }
}
