//! How one repository asset's records relate, for its owner (NX-6 section 7).
//!
//! `GET .../assets/{asset}/relationships`: the `nv.relationships/1` document
//! (`nv_authority_pg::relationships`), computed from what the store holds in
//! one snapshot under the owner's scope. Signed out, a malformed or unknown
//! asset, an asset of another workspace and a caller who is not its owner are
//! refused as every other asset read refuses them. Nothing is asked of GitHub
//! or of any third party.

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

async fn relationships(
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
        .relationships(&who.principal, &who.workspace, &asset_id)
        .await
    {
        Ok(Ok(document)) => finish(Json(document).into_response(), &correlation),
        Ok(Err(refusal)) => refused(refusal, &correlation),
        Err(_) => unavailable(&correlation),
    }
}

pub fn routes(assets: Assets) -> Router {
    Router::new()
        .route(
            &format!("{PREFIX}/assets/{{asset_id}}/relationships"),
            get(relationships),
        )
        .with_state(assets)
}
