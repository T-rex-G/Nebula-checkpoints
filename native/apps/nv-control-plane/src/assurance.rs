//! What was claimed of a repository, asked about again when something it rests
//! on changes (NX-7, ADR-127).
//!
//! `GET .../assurance` and `GET .../assets/{asset}/assurance`: what a workspace
//! may rely on, for its owner, with every reason and, of one repository, all
//! that became of each claim. `POST .../assets/{asset}/assurance/records`: a
//! qualification record its owner hands in, read whole or not at all.
//! `POST .../assurance/policies/revoke`: the owner takes a policy back.
//!
//! The loop asks the database every few seconds which repositories' facts are
//! other than when their claims were last asked about, and asks again of those
//! alone. It reads nothing else and asks nobody: an advisory comes by the
//! operator's file (ADR-125), a commit by a scan, a build by its record. What
//! could not be asked again is not said to stand meanwhile: the store sees to
//! that when it is read, whether this loop runs or not.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::body::Bytes;
use axum::extract::{DefaultBodyLimit, Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use nv_authority::session::is_lower_uuid;
use nv_authority_pg::StoreError;
use nv_authority_pg::assets::{AssetStore, Refused};
use nv_authority_pg::assurance::{LONGEST, Record};
use serde::Deserialize;
use serde_json::{Value, json};
use tokio::sync::{Notify, Semaphore};

use crate::advisory_feed::EVERY;
use crate::assets::{Assets, caller, finish, refuse, refused, unavailable};
use crate::mint_correlation_id;
use crate::scans::{ENGINE_VERSION, PREFIX, STANDING_BYTES};

/// How long a repository that could not be asked about is left before it is
/// tried again: a minute, twice as long each time after, and about an hour at
/// the most.
const AGAIN: Duration = Duration::from_secs(60);
const DOUBLED_AT_MOST: u32 = 6;
/// How many repositories are asked for at once.
const AT_ONCE: i64 = 100;
/// The longest that the first round waits for the first look at the feed.
const FIRST_LOOK: Duration = Duration::from_secs(60);
/// The longest reason a policy is taken back for.
const LONGEST_REASON: usize = 500;
/// How many answers are read at once, which is fewer than the store has
/// connections, and how long a caller waits for a place among them.
static READS: Semaphore = Semaphore::const_new(2);
const PATIENT: Duration = Duration::from_secs(2);

/// The repositories that could not be asked about: when last, and how often in a row.
pub type Failed = HashMap<String, (Instant, u32)>;

fn left_for(times: u32) -> Duration {
    AGAIN.saturating_mul(2_u32.pow(times.saturating_sub(1).min(DOUBLED_AT_MOST)))
}

/// Asks about what is due for as long as it is let run. Where the deployment
/// has a feed, `looked` tells of the first look at it: before that it has not
/// been read for as long as the plane was down, and every claim that listens to
/// it would be recalled for nothing.
pub async fn run(assets: Assets, looked: Option<Arc<Notify>>) {
    if let Some(looked) = looked {
        let _ = tokio::time::timeout(FIRST_LOOK, looked.notified()).await;
    }
    let pin = assets.ruleset_pin.as_deref();
    while let Err(error) = assets.store.rules_in_force(ENGINE_VERSION, pin).await {
        tracing::warn!(?error, "the rules in force could not be written down");
        tokio::time::sleep(EVERY).await;
    }
    let mut failed = Failed::new();
    loop {
        if !round(&assets.store, &mut failed).await {
            tokio::time::sleep(EVERY).await;
        }
    }
}

/// Asks about every repository that is due, and says whether more are due
/// already. One that cannot be is left for a while, and holds up no other.
pub async fn round(store: &AssetStore, failed: &mut Failed) -> bool {
    failed.retain(|_, (at, times)| at.elapsed() < left_for(*times).saturating_mul(2));
    let aside = failed
        .iter()
        .filter(|(_, (at, times))| at.elapsed() < left_for(*times))
        .map(|(asset, _)| asset.clone())
        .collect();
    let due = match store.to_review(aside, AT_ONCE).await {
        Ok(due) => due,
        Err(error) => {
            tracing::warn!(
                ?error,
                "which claims are to be asked about again is not known"
            );
            return false;
        }
    };
    let listed = i64::try_from(due.len()).unwrap_or(i64::MAX);
    let mut asked = false;
    for asset in due {
        match store.review(&asset, &mint_correlation_id()).await {
            Ok(Some(one)) => {
                asked = true;
                failed.remove(&asset);
                let (recalled, restored) = (one.recalled, one.restored);
                if recalled > 0 || restored > 0 {
                    tracing::info!(
                        recalled,
                        restored,
                        "a repository's claims were asked about again"
                    );
                }
            }
            // Asked about by another plane, or no longer due.
            Ok(None) => {}
            Err(error @ (StoreError::Migrating | StoreError::Schema(_))) => {
                tracing::warn!(?error, "no claim is asked about on another schema");
                return false;
            }
            Err(error) => {
                tracing::warn!(
                    ?error,
                    asset,
                    "a repository's claims could not be asked about"
                );
                let times = failed.get(&asset).map_or(0, |(_, times)| *times);
                failed.insert(asset, (Instant::now(), times.saturating_add(1)));
            }
        }
    }
    listed >= AT_ONCE && asked
}

/// What the workspace, or one repository of it, may rely on.
async fn told(assets: &Assets, headers: &HeaderMap, asset_id: Option<&str>) -> Response {
    let correlation = mint_correlation_id();
    let who = match caller(assets, headers, &correlation).await {
        Ok(who) => who,
        Err(response) => return response,
    };
    if asset_id.is_some_and(|id| !is_lower_uuid(id)) {
        return refused(Refused::Unknown, &correlation);
    }
    let Ok(Ok(_place)) = tokio::time::timeout(PATIENT, READS.acquire()).await else {
        return unavailable(&correlation);
    };
    let read = assets
        .store
        .assurance(&who.principal, &who.workspace, asset_id);
    match read.await {
        Ok(Ok(read)) => finish(
            Json(read.within(STANDING_BYTES)).into_response(),
            &correlation,
        ),
        Ok(Err(refusal)) => refused(refusal, &correlation),
        Err(_) => unavailable(&correlation),
    }
}

async fn all(State(assets): State<Assets>, headers: HeaderMap) -> Response {
    told(&assets, &headers, None).await
}

async fn one(
    State(assets): State<Assets>,
    headers: HeaderMap,
    Path(asset_id): Path<String>,
) -> Response {
    told(&assets, &headers, Some(&asset_id)).await
}

/// Why a record is not taken, in words for whoever wrote it.
fn unread(reason: &str) -> &'static str {
    match reason {
        "record_too_large" => "The record is longer than 32 KiB.",
        "record_repeats" => {
            "The record names a part, a claim, or what a claim rests on more than once."
        }
        "record_rests_on_nothing_named" => {
            "A claim rests on a part that the record does not name among its components."
        }
        _ => "This is not a qualification record in the form that is read here.",
    }
}

async fn take(
    State(assets): State<Assets>,
    headers: HeaderMap,
    Path(asset_id): Path<String>,
    body: Bytes,
) -> Response {
    let correlation = mint_correlation_id();
    let who = match caller(&assets, &headers, &correlation).await {
        Ok(who) => who,
        Err(response) => return response,
    };
    if !is_lower_uuid(&asset_id) {
        return refused(Refused::Unknown, &correlation);
    }
    let read = serde_json::from_slice::<Value>(&body)
        .map_err(|_| "record_unreadable")
        .and_then(|document| Record::read(&document));
    let record = match read {
        Ok(record) => record,
        Err(reason) => {
            let (status, code) = (StatusCode::BAD_REQUEST, "ASSURANCE_RECORD_INVALID");
            return refuse(status, code, unread(reason), &correlation);
        }
    };
    let (p, w) = (&who.principal, &who.workspace);
    let taken = assets
        .store
        .take_record(p, w, &asset_id, record, &correlation)
        .await;
    match taken {
        Ok(Ok(taken)) => {
            let status = if taken.again {
                StatusCode::OK
            } else {
                StatusCode::CREATED
            };
            finish((status, Json(taken)).into_response(), &correlation)
        }
        Ok(Err(refusal)) => refused(refusal, &correlation),
        Err(_) => unavailable(&correlation),
    }
}

/// A policy in one version, and why it is taken back.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Revoked {
    policy_id: String,
    policy_version: i32,
    reason: String,
}

async fn revoke(State(assets): State<Assets>, headers: HeaderMap, body: Bytes) -> Response {
    let correlation = mint_correlation_id();
    let who = match caller(&assets, &headers, &correlation).await {
        Ok(who) => who,
        Err(response) => return response,
    };
    let asked = serde_json::from_slice::<Revoked>(&body).ok().filter(|one| {
        one.reason.trim() == one.reason
            && (1..=LONGEST_REASON).contains(&one.reason.chars().count())
            && !one.reason.chars().any(char::is_control)
    });
    let Some(asked) = asked else {
        return refuse(
            StatusCode::BAD_REQUEST,
            "ASSURANCE_POLICY_INVALID",
            "Name the policy, its version, and why it is taken back.",
            &correlation,
        );
    };
    let (p, w) = (&who.principal, &who.workspace);
    let policy = (asked.policy_id.as_str(), asked.policy_version);
    let revoked = assets
        .store
        .revoke_qualification_policy(p, w, policy, &asked.reason, &correlation)
        .await;
    match revoked {
        Ok(Ok(done)) => finish(
            Json(json!({ "revoked": true, "again": !done })).into_response(),
            &correlation,
        ),
        Ok(Err(refusal)) => refused(refusal, &correlation),
        Err(_) => unavailable(&correlation),
    }
}

pub fn routes(assets: Assets) -> Router {
    Router::new()
        .route(&format!("{PREFIX}/assurance"), get(all))
        .route(&format!("{PREFIX}/assets/{{asset_id}}/assurance"), get(one))
        .route(
            &format!("{PREFIX}/assets/{{asset_id}}/assurance/records"),
            post(take).layer(DefaultBodyLimit::max(LONGEST)),
        )
        .route(
            &format!("{PREFIX}/assurance/policies/revoke"),
            post(revoke).layer(DefaultBodyLimit::max(4096)),
        )
        .with_state(assets)
}
