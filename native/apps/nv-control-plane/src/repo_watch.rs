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

/// The most parts of what is past its time that are let go of in one go.
const TIDY_PARTS: usize = 20;

/// The operator's setting `NV_AUTOMATIC_SCANS`: `0` has the deployment look at
/// nothing and queue no automatic scan, whatever its owners approved, and keeps
/// their approvals. One already queued or running goes on, as after a pause.
///
/// # Errors
///
/// Any other value than `0` and `1`: a switch that is misspelt must not be read
/// as on.
pub fn allowed(setting: Option<&str>) -> Result<bool, String> {
    match setting {
        None | Some("1") => Ok(true),
        Some("0") => Ok(false),
        Some(_) => Err("NV_AUTOMATIC_SCANS must be 1 or 0 when set".to_owned()),
    }
}

/// Looks at what is due for as long as it is let run, where this deployment
/// makes looks at all. What is past its time is let go of either way: an
/// approval ends on its date also where nothing is read on it.
pub async fn run(assets: Assets) {
    let mut looks = JoinSet::new();
    let mut tidied = Instant::now();
    loop {
        tokio::time::sleep(EVERY).await;
        while looks.try_join_next().is_some() {}
        if assets.makes_looks() {
            begin(&assets, &mut looks).await;
        }
        if tidied.elapsed() >= TIDY {
            tidied = Instant::now();
            tidy(&assets).await;
        }
    }
}

/// Lets go of what is past its time, a part after another while there is more,
/// so that a backlog shrinks however fast it was made.
async fn tidy(assets: &Assets) {
    let correlation = mint_correlation_id();
    for _ in 0..TIDY_PARTS {
        match assets.store.tidy_watches(&correlation).await {
            Ok(tidied) if tidied.more => {}
            Ok(_) => return,
            Err(error) => {
                tracing::warn!(?error, "what is past its time was not let go of");
                return;
            }
        }
    }
    tracing::warn!("more is past its time than one round lets go of");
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
    let mut verified = false;
    let asked = ask(assets, &look, &correlation, &mut verified);
    let asked = tokio::time::timeout(ASKED, asked).await;
    let (found, branch, pin) = match asked.unwrap_or(Err(ProviderFailure::Timeout.code())) {
        Ok(found) => found,
        Err(reason) => {
            let failed = store.fail_look(look, reason, verified, &correlation).await;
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
        ruleset_digest: assets.ruleset_pin.as_deref().map(str::to_owned),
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
/// the app: that reads its name by its id, and ends what GitHub took away. It is
/// asked when looks begin to fail, and once a day while they go on
/// (`may_verify`): a branch that stays unreadable, or an installation that stays
/// suspended, is no reason to read a whole installation at every look.
/// `verified` says that GitHub answered it, whatever comes next; a question it
/// did not answer is asked again with the next look.
async fn ask(
    assets: &Assets,
    look: &Look,
    correlation: &str,
    verified: &mut bool,
) -> Result<(Authorised, String, PinnedRevision), &'static str> {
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
            Ok(()) if *verified || !look.may_verify || !ends_soon(&found.grant) => {
                match pin_head(assets, &look.workspace_id, &found).await {
                    Ok((branch, pin)) => return Ok((found, branch, pin)),
                    Err(
                        error @ (ProviderFailure::NotFound
                        | ProviderFailure::Rejected
                        | ProviderFailure::Forbidden
                        | ProviderFailure::Unauthorized),
                    ) if look.may_verify => error.code(),
                    Err(error) => return Err(error.code()),
                }
            }
            Ok(()) => "proof_stale",
            Err(reason @ ("proof_stale" | "fenced")) if look.may_verify => reason,
            Err(reason) => return Err(reason),
        };
        if *verified {
            return Err(reason);
        }
        let connection = assets
            .store
            .connection_for_asset(&look.approved_by, &look.workspace_id, &look.asset_id)
            .await;
        let connection = match connection {
            Ok(Ok(facts)) => facts.connection_id,
            Ok(Err(refusal)) => return Err(refusal.reason()),
            Err(_) => return Err("store_unavailable"),
        };
        match verify_by_system(assets, &connection, "admission", correlation).await {
            Ok(true) => *verified = true,
            Ok(false) => return Err(Refused::Changed.reason()),
            // The installation is gone, or closed to the app, and no event told: fenced
            // as an owner's own verification fences it. Not for a refusal of the app's
            // credential, which says nothing of any one installation.
            Err(ProviderFailure::NotFound | ProviderFailure::Forbidden) => {
                *verified = true;
                let fenced = assets
                    .store
                    .fence(None, &connection, UNREACHABLE, correlation)
                    .await;
                return Err(match fenced {
                    // Or fenced so already, by a look at another of its repositories.
                    Ok(Ok(()) | Err(Refused::Unknown)) => UNREACHABLE,
                    Ok(Err(refusal)) => refusal.reason(),
                    Err(_) => "store_unavailable",
                });
            }
            Err(error) => return Err(error.code()),
        }
    }
}

/// Why a connection is fenced whose installation the app cannot reach.
const UNREACHABLE: &str = "installation_unreachable";

/// Whether a scan queued on this authority now could outlast it.
fn ends_soon(grant: &GrantRow) -> bool {
    let now = now_micros();
    now.saturating_sub(grant.proof_verified_at.micros()) >= PROOF_MICROS
        || grant.expires_at.micros().saturating_sub(now) < LEFT_MICROS
}

/// What an owner sends: what they approve, for ninety days from now, or that
/// what they approved is paused or goes on. Never both, so that a page that
/// shows an old approval cannot renew or change it by a pause.
#[derive(Deserialize)]
#[serde(untagged, rename_all_fields = "camelCase", deny_unknown_fields)]
enum Asked {
    Approve {
        on_push: bool,
        every: Option<String>,
    },
    Pause {
        paused: bool,
    },
}

/// What a body asks for, when it is something this plane does.
#[derive(Debug, PartialEq, Eq)]
enum Change {
    Approve(Wish),
    Pause(bool),
}

fn change_of(body: &[u8]) -> Option<Change> {
    match serde_json::from_slice(body).ok()? {
        Asked::Pause { paused } => Some(Change::Pause(paused)),
        Asked::Approve { on_push, every } => {
            let every = match every {
                None => None,
                Some(text) => Some(Every::from_text(&text)?),
            };
            (on_push || every.is_some()).then_some(Change::Approve(Wish { on_push, every }))
        }
    }
}

/// What the workspace follows, whether this deployment looks at any of it, and
/// what its scans wait for.
async fn listed(assets: &Assets, who: &Caller, correlation: &str) -> Response {
    match assets.store.watches(&who.principal, &who.workspace).await {
        Ok(Ok(watches)) => finish(
            Json(json!({
                "watches": watches,
                "most": WATCHES_PER_WORKSPACE,
                "looks": assets.makes_looks(),
                "queue": queue(assets),
            }))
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
    let Some(change) = change_of(&body) else {
        return refuse(
            StatusCode::BAD_REQUEST,
            "WATCH_INVALID",
            "Say whether to scan on each push, every day or every week, or only whether to pause.",
            &correlation,
        );
    };
    let (store, principal, workspace) = (&assets.store, &who.principal, &who.workspace);
    let done = match change {
        Change::Approve(wish) => {
            store
                .set_watch(principal, workspace, &asset, wish, &correlation)
                .await
        }
        Change::Pause(paused) => {
            store
                .pause_watch(principal, workspace, &asset, paused, &correlation)
                .await
        }
    };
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
    use super::{Change, Every, Wish, allowed, change_of};

    #[test]
    fn an_owner_approves_or_pauses_and_never_both() {
        let approve = |on_push, every| Some(Change::Approve(Wish { on_push, every }));
        for (body, asked) in [
            (r#"{"onPush":true,"every":null}"#, approve(true, None)),
            (
                r#"{"onPush":false,"every":"week"}"#,
                approve(false, Some(Every::Week)),
            ),
            (r#"{"paused":true}"#, Some(Change::Pause(true))),
            (r#"{"paused":false}"#, Some(Change::Pause(false))),
        ] {
            assert_eq!(change_of(body.as_bytes()), asked, "{body}");
        }
        for refused in [
            r#"{"onPush":false,"every":null}"#,
            r#"{"onPush":true,"every":"hour"}"#,
            r#"{"onPush":true,"every":24}"#,
            r#"{"onPush":"yes","every":"day"}"#,
            r#"{"onPush":true,"every":"day","paused":false}"#,
            r#"{"onPush":true,"every":"day","expiresAt":"2099-01-01"}"#,
            r#"{"paused":"yes"}"#,
            "{}",
            "",
        ] {
            assert_eq!(change_of(refused.as_bytes()), None, "{refused}");
        }
    }

    #[test]
    fn a_switch_that_is_misspelt_is_not_on() {
        assert_eq!(allowed(None), Ok(true));
        assert_eq!(allowed(Some("1")), Ok(true));
        assert_eq!(allowed(Some("0")), Ok(false));
        for setting in ["", "off", "false", "no", "00"] {
            assert!(allowed(Some(setting)).is_err(), "{setting}");
        }
    }
}
