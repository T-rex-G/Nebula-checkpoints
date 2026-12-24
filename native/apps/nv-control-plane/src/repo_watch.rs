//! A connected repository that is followed because its owner asked (NX-7,
//! ADR-123): the routes an owner approves, pauses and ends that by, and the
//! looks at its default branch that nobody asks for one by one.
//!
//! The authority is the owner's approval, and not a session: each look is made
//! on the approver's standing at that moment, the repository's own authority,
//! and the approval's dates, and what it leads to is a scan admitted by the
//! same judge as one an owner asks for. A signed push only makes a look come
//! sooner. What a scan reads is where GitHub says the branch is when it is
//! asked, so a delivery that is lost, late or repeated decides nothing.
//!
//! A look lost with this process is made again once its reservation lapses,
//! and is waited out like one that failed: it was charged as it began.

use std::time::{Duration, Instant};

use axum::body::Bytes;
use axum::extract::{DefaultBodyLimit, Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Json, Router};
use nv_authority::connection::{GrantRow, PinnedRevision, ProviderFailure};
use nv_authority::session::is_lower_uuid;
use nv_authority_pg::assets::{Authorised, Refused};
use nv_authority_pg::scans::Budget;
use nv_authority_pg::watch::{Due, Every, Head, Look, Offer, Settled, WATCHES_PER_WORKSPACE, Wish};
use nv_github::codec;
use serde::Deserialize;
use serde_json::json;
use tokio::task::JoinSet;

use crate::assets::{
    Assets, Caller, caller, finish, now_micros, refuse, refused, unavailable, verify_by_system,
};
use crate::mint_correlation_id;
use crate::scans::{ENGINE_VERSION, PREFIX, RULESET, allows, pin_head, queue};
use crate::site_schedule::given;

/// How often the plane asks what is to be looked at.
pub const EVERY: Duration = Duration::from_secs(2);
/// The most looks at once, for everyone: one workspace has one at most.
const AT_ONCE: usize = 4;
/// How long GitHub may take over one look, every request of it together; less
/// than its reservation lasts (`nv_authority_pg::watch::LOOK_SECONDS`).
const ASKED: Duration = Duration::from_secs(45);
/// How often what is kept for a time only is let go of.
const TIDY: Duration = Duration::from_secs(60);
/// How old a proof may be when a scan is queued on it. It lasts a day, and a
/// scan whose proof ends under it is wasted.
const PROOF_MICROS: i64 = 23 * 3_600 * 1_000_000;
/// How long an authority must still last then.
const LEFT_MICROS: i64 = 3_600 * 1_000_000;

/// Looks at what is due for as long as it is let run, or returns at once
/// where the deployment takes no scan workers: nothing would be read.
pub async fn run(assets: Assets) {
    if assets.worker_digest.is_none() {
        return;
    }
    let mut looks = JoinSet::new();
    let mut tidied = Instant::now();
    loop {
        tokio::time::sleep(EVERY).await;
        while looks.try_join_next().is_some() {}
        begin(&assets, &mut looks).await;
        if tidied.elapsed() >= TIDY {
            tidied = Instant::now();
            if let Err(error) = assets.store.tidy_watches().await {
                tracing::warn!(?error, "what is past its time was not let go of");
            }
        }
    }
}

/// Looks at what is due now, and waits for each: how many looks were begun.
pub async fn turn(assets: &Assets) -> usize {
    let mut looks = JoinSet::new();
    begin(assets, &mut looks).await;
    let begun = looks.len();
    while looks.join_next().await.is_some() {}
    begun
}

async fn begin(assets: &Assets, looks: &mut JoinSet<()>) {
    let free = AT_ONCE.saturating_sub(looks.len());
    let Some(limit) = i64::try_from(free).ok().filter(|free| *free > 0) else {
        return;
    };
    let due = given(
        assets.store.due_looks(limit).await,
        "what is to be looked at",
    );
    for due in due.unwrap_or_default() {
        let assets = assets.clone();
        looks.spawn(async move { look(&assets, &due).await });
    }
}

/// One look: reserved, made, and settled by what it found.
async fn look(assets: &Assets, due: &Due) {
    let correlation = mint_correlation_id();
    let store = &assets.store;
    let Some(ticket) = codec::random_value(32) else {
        return;
    };
    let digest = codec::sha256_hex(ticket.as_bytes());
    let reserved = store.begin_look(due, &digest, &correlation).await;
    let Some(look) = given(reserved, "a look at a branch").flatten() else {
        return;
    };
    let asked = tokio::time::timeout(ASKED, ask(assets, &look, &correlation)).await;
    let (found, branch, pin) = match asked.unwrap_or(Err(ProviderFailure::Timeout.code())) {
        Ok(found) => found,
        Err(reason) => {
            let failed = store.fail_look(look, reason, &correlation).await;
            given(failed, "a look that failed");
            return;
        }
    };
    let trigger = look.trigger.as_str();
    let offer = Offer {
        authority_id: found.grant.authority_id.clone(),
        authority_epoch: found.grant.epoch,
        engine_version: ENGINE_VERSION,
        ruleset: RULESET,
        budget: Budget::DEFAULT,
    };
    let (workspace, asset, owner) = (
        look.workspace_id.clone(),
        look.asset_id.clone(),
        look.approved_by.clone(),
    );
    let issuer = assets.issuer.clone();
    // Judged again where the scan is recorded, as an owner's request is.
    let judge = move |now: Option<&Authorised>| {
        allows(
            &issuer,
            [&workspace, &asset, &owner],
            (&found.grant.authority_id, found.grant.epoch),
            now,
        )
    };
    let head = Head {
        branch,
        sha: pin.revision().to_owned(),
    };
    let settled = store
        .settle_look(look, head, offer, judge, &correlation)
        .await;
    if let Some(Settled::Scan(_)) = given(settled, "what a look found") {
        tracing::info!(trigger, "a followed repository's scan was queued");
    }
}

/// Where the branch is, and the authority it was asked under. The connection is
/// verified again first, once and for no one, when its proof is over or nearly,
/// or when GitHub answers as if the repository were gone, moved or closed to
/// the app: that reads its name by its id, and ends what GitHub took away.
async fn ask(
    assets: &Assets,
    look: &Look,
    correlation: &str,
) -> Result<(Authorised, String, PinnedRevision), &'static str> {
    let mut verified = false;
    loop {
        let read = assets
            .store
            .authority(None, &look.workspace_id, &look.asset_id)
            .await;
        let found = match read {
            Ok(Ok(Some(found))) => found,
            Ok(_) => return Err("no_authority"),
            Err(_) => return Err("store_unavailable"),
        };
        let allowed = allows(
            &assets.issuer,
            [&look.workspace_id, &look.asset_id, &look.approved_by],
            (&found.grant.authority_id, found.grant.epoch),
            Some(&found),
        );
        let reason = match allowed {
            Ok(()) if verified || !ends_soon(&found.grant) => {
                match pin_head(assets, &look.workspace_id, &found).await {
                    Ok((branch, pin)) => return Ok((found, branch, pin)),
                    Err(
                        error @ (ProviderFailure::NotFound
                        | ProviderFailure::Rejected
                        | ProviderFailure::Forbidden
                        | ProviderFailure::Unauthorized),
                    ) => error.code(),
                    Err(error) => return Err(error.code()),
                }
            }
            Ok(()) => "proof_stale",
            Err(reason @ ("proof_stale" | "fenced")) => reason,
            Err(reason) => return Err(reason),
        };
        if verified {
            return Err(reason);
        }
        verified = true;
        let connection = assets
            .store
            .connection_for_asset(&look.approved_by, &look.workspace_id, &look.asset_id)
            .await;
        let connection = match connection {
            Ok(Ok(facts)) => facts.connection_id,
            Ok(Err(refusal)) => return Err(refusal.reason()),
            Err(_) => return Err("store_unavailable"),
        };
        let recorded = verify_by_system(assets, &connection, "admission", correlation)
            .await
            .map_err(ProviderFailure::code)?;
        if !recorded {
            return Err(Refused::Changed.reason());
        }
    }
}

/// Whether a scan queued on this authority now could outlast it.
fn ends_soon(grant: &GrantRow) -> bool {
    let now = now_micros();
    now.saturating_sub(grant.proof_verified_at.micros()) >= PROOF_MICROS
        || grant.expires_at.micros().saturating_sub(now) < LEFT_MICROS
}

/// What an owner sends to have a repository followed.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Asked {
    on_push: bool,
    every: Option<String>,
    paused: bool,
}

/// The wish a body states, when it states one that asks for something.
fn wish_of(body: &[u8]) -> Option<Wish> {
    let asked: Asked = serde_json::from_slice(body).ok()?;
    let every = match asked.every {
        None => None,
        Some(text) => Some(Every::from_text(&text)?),
    };
    (asked.on_push || every.is_some()).then_some(Wish {
        on_push: asked.on_push,
        every,
        paused: asked.paused,
    })
}

/// What the workspace follows, and what its scans wait for.
async fn listed(assets: &Assets, who: &Caller, correlation: &str) -> Response {
    match assets.store.watches(&who.principal, &who.workspace).await {
        Ok(Ok(watches)) => finish(
            Json(
                json!({ "watches": watches, "most": WATCHES_PER_WORKSPACE, "queue": queue(assets) }),
            )
            .into_response(),
            correlation,
        ),
        Ok(Err(refusal)) => refused(refusal, correlation),
        Err(_) => unavailable(correlation),
    }
}

async fn list(State(assets): State<Assets>, headers: HeaderMap) -> Response {
    let correlation = mint_correlation_id();
    match caller(&assets, &headers, &correlation).await {
        Ok(who) => listed(&assets, &who, &correlation).await,
        Err(response) => response,
    }
}

/// The latest changes at the provider that were taken in for a repository, and what came of each.
async fn events(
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
    match assets
        .store
        .watch_events(&who.principal, &who.workspace, &asset)
        .await
    {
        Ok(Ok(events)) => finish(
            Json(json!({ "assetId": asset, "events": events })).into_response(),
            &correlation,
        ),
        Ok(Err(refusal)) => refused(refusal, &correlation),
        Err(_) => unavailable(&correlation),
    }
}

async fn set(
    State(assets): State<Assets>,
    headers: HeaderMap,
    Path(asset): Path<String>,
    body: Bytes,
) -> Response {
    let correlation = mint_correlation_id();
    let who = match caller(&assets, &headers, &correlation).await {
        Ok(who) => who,
        Err(response) => return response,
    };
    if !is_lower_uuid(&asset) {
        return refused(Refused::Unknown, &correlation);
    }
    let Some(wish) = wish_of(&body) else {
        return refuse(
            StatusCode::BAD_REQUEST,
            "WATCH_INVALID",
            "Say whether to scan on each push, every day or every week, and whether it is paused.",
            &correlation,
        );
    };
    let done = assets
        .store
        .set_watch(&who.principal, &who.workspace, &asset, wish, &correlation)
        .await;
    match done {
        Ok(Ok(())) => listed(&assets, &who, &correlation).await,
        Ok(Err(refusal)) => refused(refusal, &correlation),
        Err(_) => unavailable(&correlation),
    }
}

async fn end(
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
    let done = assets
        .store
        .end_watch(&who.principal, &who.workspace, &asset, &correlation)
        .await;
    match done {
        Ok(Ok(())) => listed(&assets, &who, &correlation).await,
        Ok(Err(refusal)) => refused(refusal, &correlation),
        Err(_) => unavailable(&correlation),
    }
}

pub fn routes(assets: Assets) -> Router {
    Router::new()
        .route(&format!("{PREFIX}/watches"), get(list))
        .route(
            &format!("{PREFIX}/assets/{{asset_id}}/watch"),
            get(events)
                .post(set)
                .delete(end)
                .layer(DefaultBodyLimit::max(1024)),
        )
        .with_state(assets)
}

#[cfg(test)]
mod tests {
    use super::{Every, Wish, wish_of};

    #[test]
    fn a_wish_asks_for_something_and_says_nothing_else() {
        assert_eq!(
            wish_of(br#"{"onPush":true,"every":null,"paused":false}"#),
            Some(Wish {
                on_push: true,
                every: None,
                paused: false
            })
        );
        assert_eq!(
            wish_of(br#"{"onPush":false,"every":"week","paused":true}"#),
            Some(Wish {
                on_push: false,
                every: Some(Every::Week),
                paused: true
            })
        );
        for refused in [
            r#"{"onPush":false,"every":null,"paused":false}"#,
            r#"{"onPush":true,"every":"hour","paused":false}"#,
            r#"{"onPush":true,"every":24,"paused":false}"#,
            r#"{"onPush":"yes","every":"day","paused":false}"#,
            r#"{"onPush":true,"every":"day"}"#,
            r#"{"onPush":true,"every":"day","paused":false,"expiresAt":"2099-01-01"}"#,
            "",
        ] {
            assert_eq!(wish_of(refused.as_bytes()), None, "{refused}");
        }
    }
}
