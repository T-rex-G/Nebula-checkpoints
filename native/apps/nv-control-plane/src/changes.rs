//! What changed in an asset's tree between its two latest succeeded scans,
//! for its owner (NX-6, D1a).
//!
//! `GET .../assets/{asset}/changes`: the two scans' recorded listings joined
//! on path, each path added, removed or modified counted and the first of
//! each named; `unknown`, with the reason, while fewer than two scans
//! succeeded or either listing is missing or truncated. A preview read from
//! what the store holds: nothing is asked of GitHub, and nothing is restored.

use axum::extract::{Path, State};
use axum::http::HeaderMap;
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Json, Router};
use nv_authority::session::is_lower_uuid;
use nv_authority_pg::assets::Refused;

use crate::assets::{Assets, caller, finish, refused, unavailable};
use crate::mint_correlation_id;
use crate::scans::PREFIX;

async fn changes(
    State(assets): State<Assets>,
    headers: HeaderMap,
    Path(asset_id): Path<String>,
) -> Response {
    let correlation = mint_correlation_id();
    let who = match caller(&assets, &headers, &correlation).await {
        Ok(who) => who,
        Err(response) => return response,
    };
    if !is_lower_uuid(&asset_id) {
        return refused(Refused::Unknown, &correlation);
    }
    match assets
        .store
        .tree_changes(&who.principal, &who.workspace, &asset_id)
        .await
    {
        Ok(Ok(changes)) => finish(Json(changes).into_response(), &correlation),
        Ok(Err(refusal)) => refused(refusal, &correlation),
        Err(_) => unavailable(&correlation),
    }
}

pub fn routes(assets: Assets) -> Router {
    Router::new()
        .route(
            &format!("{PREFIX}/assets/{{asset_id}}/changes"),
            get(changes),
        )
        .with_state(assets)
}
