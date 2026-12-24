//! Whether a repository has moved past the commit that was scanned, asked for
//! by its owner (NX-6, B1).
//!
//! `POST .../assets/{asset}/head`: admitted as a scan is, then the default
//! branch's commit read with a token for that repository alone and kept with
//! the time it was asked. An answer under a minute old is given again without
//! asking. It never queues a scan (ADR-113 section 8): the owner decides.

use axum::extract::{Path, State};
use axum::http::HeaderMap;
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use axum::{Json, Router};
use nv_authority::session::is_lower_uuid;
use nv_authority_pg::assets::Refused;
use nv_authority_pg::head::Head;
use serde_json::json;

use crate::assets::{Assets, caller, finish, refused, unavailable};
use crate::mint_correlation_id;
use crate::scans::{PREFIX, admission_unavailable, admitted, pin_head};

fn answer(asset: &str, head: &Head, correlation: &str) -> Response {
    finish(
        Json(json!({ "assetId": asset, "head": head })).into_response(),
        correlation,
    )
}

async fn check(
    State(assets): State<Assets>,
    headers: HeaderMap,
    Path(asset): Path<String>,
) -> Response {
    let correlation = mint_correlation_id();
    let who = match caller(&assets, &headers, &correlation).await {
        Ok(who) => who,
        Err(response) => return response,
    };
    if !is_lower_uuid(&asset) {
        return refused(Refused::Unknown, &correlation);
    }
    let found = match admitted(&assets, &who, &asset, &correlation).await {
        Ok(found) => found,
        Err(response) => return response,
    };
    match assets
        .store
        .recent_head(&who.principal, &who.workspace, &asset)
        .await
    {
        Ok(Ok(Some(head))) => return answer(&asset, &head, &correlation),
        Ok(Ok(None)) => {}
        Ok(Err(refusal)) => return refused(refusal, &correlation),
        Err(_) => return unavailable(&correlation),
    }
    let pin = match pin_head(&assets, &who.workspace, &found).await {
        Ok(pin) => pin,
        Err(error) => {
            return admission_unavailable(&assets, &who, &asset, error, &correlation).await;
        }
    };
    match assets
        .store
        .record_head(
            &who.principal,
            &who.workspace,
            &asset,
            (&found.grant.authority_id, found.grant.epoch),
            (&found.default_branch, pin.revision()),
        )
        .await
    {
        Ok(Ok(head)) => answer(&asset, &head, &correlation),
        Ok(Err(refusal)) => refused(refusal, &correlation),
        Err(_) => unavailable(&correlation),
    }
}

pub fn routes(assets: Assets) -> Router {
    Router::new()
        .route(&format!("{PREFIX}/assets/{{asset_id}}/head"), post(check))
        .with_state(assets)
}
