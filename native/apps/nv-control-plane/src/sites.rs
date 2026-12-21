//! A workspace's sites (NX-6 continuation, mission §6, migration 048): the
//! domains and hosts its owner registers with no provider, proves control
//! of, and approves passive monitoring for.
//!
//! Under `/api/assets/v1/sites`, for the signed-in owner of the session's
//! workspace: the list and one site; `POST` registers `{kind, target}`;
//! `.../challenge` issues `{method}` and answers its instructions, token and
//! all, this once; `.../verify` reads the open challenge through the
//! deployment's [`SiteProbe`] and records the verdict; `.../policy` approves
//! `{classes, intervalSeconds, dailyBudget, lifetimeSeconds}` or, `DELETE`d,
//! revokes it; `.../observe` admits one observation of `{class}`, reads it,
//! and records what came back; `DELETE` removes the site. The list says whether
//! this deployment reads sites (`checks`); where it does not, a challenge, a
//! verification and an observation are refused `SITE_CHECKS_OFF`.
//!
//! The store decides each step in its own transaction (`nv_authority::site`
//! for the rules). The plane's own steps (the verification, the admission and
//! the record) run in the store's system scope, so each route first reads the
//! site in the owner's scope: another workspace's site, or a caller who is not
//! its owner, is refused before anything is read from the site.

use std::sync::Arc;

use axum::body::Bytes;
use axum::extract::{DefaultBodyLimit, Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use nv_authority::session::is_lower_uuid;
use nv_authority::site::{
    Class, Denial, Instructions, Method, Policy, Refusal, SiteKind, TargetRefusal, Terms, Verdict,
};
use nv_authority_pg::assets::{Outcome, Refused};
use nv_authority_pg::sites::Observed;
use nv_github::codec;
use serde::Deserialize;
use serde_json::{Value, json};

use crate::assets::{Assets, Caller, PREFIX, caller, finish, refuse, refused, unavailable};
use crate::mint_correlation_id;
use crate::probe::{self, Disabled, Fixture, Loopback, SiteProbe};

/// The largest request body a site route reads.
pub const BODY_LIMIT_BYTES: usize = 4096;

/// The deployment's verification capability and the names it accepts.
#[derive(Debug, Clone)]
pub struct Sites {
    pub probe: Arc<dyn SiteProbe>,
    /// A customer's public names only, or a local lab's testing names too.
    pub policy: Policy,
}

impl Default for Sites {
    /// Production's: nothing is read, and only public names are sites.
    fn default() -> Self {
        Self {
            probe: Arc::new(Disabled),
            policy: Policy::Customer,
        }
    }
}

/// The deployment's sites from `NV_SITE_PROBE` (`disabled`, the default;
/// `fixture`; or `loopback`), `NV_SITE_PROBE_LOOPBACK_PORT` (loopback's
/// port, and only loopback's) and `NV_SITE_PROBE_FIXTURES` (fixture's file
/// of scenarios, and only fixture's). A fixture or loopback probe serves a
/// local lab, which accepts the testing names; production refuses both, and
/// either variable, as it refuses the dependency lookup base.
///
/// # Errors
///
/// A malformed setting, or a lab's setting in production.
pub fn configured(
    mode: Option<&str>,
    port: Option<&str>,
    fixtures: Option<&str>,
    production: bool,
) -> Result<Sites, String> {
    let mode = mode.unwrap_or("disabled");
    if production && (mode != "disabled" || port.is_some() || fixtures.is_some()) {
        return Err(
            "NV_SITE_PROBE is disabled in production, without NV_SITE_PROBE_LOOPBACK_PORT or NV_SITE_PROBE_FIXTURES"
                .to_owned(),
        );
    }
    let probe: Arc<dyn SiteProbe> = match (mode, port, fixtures) {
        ("disabled", None, None) => return Ok(Sites::default()),
        ("fixture", None, file) => Arc::new(file.map_or_else(Fixture::new, Fixture::from_file)),
        ("loopback", Some(port), None) => Arc::new(Loopback::new(
            Some(port)
                .filter(|text| text.bytes().all(|b| b.is_ascii_digit()))
                .and_then(|text| text.parse::<u16>().ok())
                .filter(|port| *port > 0)
                .ok_or("NV_SITE_PROBE_LOOPBACK_PORT must be a port number")?,
        )),
        ("disabled" | "fixture" | "loopback", ..) => {
            return Err(
                "NV_SITE_PROBE_LOOPBACK_PORT goes with NV_SITE_PROBE=loopback only, and NV_SITE_PROBE_FIXTURES with fixture only"
                    .to_owned(),
            );
        }
        _ => return Err("NV_SITE_PROBE must be disabled, fixture or loopback".to_owned()),
    };
    Ok(Sites {
        probe,
        policy: Policy::LocalLab,
    })
}

/// The status, code and message of a site's own refusal.
#[must_use]
pub const fn refusal_of(refusal: Refusal) -> (StatusCode, &'static str, &'static str) {
    match refusal {
        Refusal::Target(target) => target_refusal(target),
        Refusal::Exists => (
            StatusCode::CONFLICT,
            "SITE_EXISTS",
            "The workspace has that site already.",
        ),
        Refusal::Limit => (
            StatusCode::CONFLICT,
            "SITE_LIMIT",
            "The workspace has as many sites as it may: 100. Remove one first.",
        ),
        Refusal::MethodUnfit => (
            StatusCode::BAD_REQUEST,
            "SITE_METHOD_UNFIT",
            "That method cannot prove control of a site of this kind: a domain is proven by a DNS record.",
        ),
        Refusal::Terms => (
            StatusCode::BAD_REQUEST,
            "SITE_POLICY_TERMS",
            "A policy names its classes once each, an interval of an hour to a week, 1 to 24 observations a day and a life of up to 90 days.",
        ),
        Refusal::NotVerified => (
            StatusCode::CONFLICT,
            "SITE_NOT_VERIFIED",
            "Prove control of the site first.",
        ),
        Refusal::Denied(denial) => denial_of(denial),
        Refusal::TicketUsed => (
            StatusCode::CONFLICT,
            "SITE_TICKET_USED",
            "That observation was recorded already.",
        ),
        Refusal::Stale => (
            StatusCode::CONFLICT,
            "SITE_OBSERVATION_STALE",
            "The site or its policy changed while it was observed. The result was not kept.",
        ),
    }
}

const fn target_refusal(refusal: TargetRefusal) -> (StatusCode, &'static str, &'static str) {
    match refusal {
        TargetRefusal::Empty => (
            StatusCode::BAD_REQUEST,
            "SITE_TARGET_EMPTY",
            "Name the domain or host.",
        ),
        TargetRefusal::TooLong => (
            StatusCode::BAD_REQUEST,
            "SITE_TARGET_TOO_LONG",
            "A name is at most 253 characters.",
        ),
        TargetRefusal::Userinfo => (
            StatusCode::BAD_REQUEST,
            "SITE_TARGET_USERINFO",
            "Give the name alone, without a user.",
        ),
        TargetRefusal::Path => (
            StatusCode::BAD_REQUEST,
            "SITE_TARGET_PATH",
            "Give the name alone, without a scheme, path, query or fragment.",
        ),
        TargetRefusal::IpLiteral => (
            StatusCode::BAD_REQUEST,
            "SITE_TARGET_IP_LITERAL",
            "An address is not a site. Give its name.",
        ),
        TargetRefusal::Port => (
            StatusCode::BAD_REQUEST,
            "SITE_TARGET_PORT",
            "Give the name alone, without a port.",
        ),
        TargetRefusal::Wildcard => (
            StatusCode::BAD_REQUEST,
            "SITE_TARGET_WILDCARD",
            "A wildcard is not a site. Give one name.",
        ),
        TargetRefusal::TrailingDot => (
            StatusCode::BAD_REQUEST,
            "SITE_TARGET_TRAILING_DOT",
            "Give the name without a trailing dot.",
        ),
        TargetRefusal::Character => (
            StatusCode::BAD_REQUEST,
            "SITE_TARGET_CHARACTER",
            "Use letters, digits, hyphens and dots; an international name as its A-labels.",
        ),
        TargetRefusal::LabelLength => (
            StatusCode::BAD_REQUEST,
            "SITE_TARGET_LABEL_LENGTH",
            "Each part of the name is 1 to 63 characters.",
        ),
        TargetRefusal::Hyphen => (
            StatusCode::BAD_REQUEST,
            "SITE_TARGET_HYPHEN",
            "No part of the name starts or ends with a hyphen.",
        ),
        TargetRefusal::SingleLabel => (
            StatusCode::BAD_REQUEST,
            "SITE_TARGET_SINGLE_LABEL",
            "Give a name of two parts or more.",
        ),
        TargetRefusal::TopLevel => (
            StatusCode::BAD_REQUEST,
            "SITE_TARGET_TOP_LEVEL",
            "The name's last part is not a top-level domain.",
        ),
        TargetRefusal::Reserved => (
            StatusCode::BAD_REQUEST,
            "SITE_TARGET_RESERVED",
            "That name is reserved and is never a public site.",
        ),
        TargetRefusal::LabOnly => (
            StatusCode::BAD_REQUEST,
            "SITE_TARGET_LAB_ONLY",
            "Names reserved for testing are sites in a local lab only.",
        ),
    }
}

const fn denial_of(denial: Denial) -> (StatusCode, &'static str, &'static str) {
    match denial {
        Denial::Removed => (
            StatusCode::CONFLICT,
            "SITE_OBSERVATION_SITE_REMOVED",
            "The site was removed.",
        ),
        Denial::NotVerified => (
            StatusCode::CONFLICT,
            "SITE_OBSERVATION_NOT_VERIFIED",
            "Prove control of the site first.",
        ),
        Denial::ProofExpired => (
            StatusCode::CONFLICT,
            "SITE_OBSERVATION_PROOF_EXPIRED",
            "The site's proof of control has expired. Verify it again.",
        ),
        Denial::ScopeExpansion => (
            StatusCode::FORBIDDEN,
            "SITE_OBSERVATION_SCOPE_EXPANSION",
            "An observation reaches the site's own name and nothing else.",
        ),
        Denial::NoPolicy => (
            StatusCode::CONFLICT,
            "SITE_OBSERVATION_NO_POLICY",
            "Approve a monitoring policy first.",
        ),
        Denial::PolicyExpired => (
            StatusCode::CONFLICT,
            "SITE_OBSERVATION_POLICY_EXPIRED",
            "The monitoring policy has expired. Approve it again.",
        ),
        Denial::ClassNotAllowed => (
            StatusCode::FORBIDDEN,
            "SITE_OBSERVATION_CLASS_NOT_ALLOWED",
            "The monitoring policy does not allow that observation.",
        ),
        Denial::TooSoon => (
            StatusCode::TOO_MANY_REQUESTS,
            "SITE_OBSERVATION_TOO_SOON",
            "That observation was made within the policy's interval.",
        ),
        Denial::BudgetSpent => (
            StatusCode::TOO_MANY_REQUESTS,
            "SITE_OBSERVATION_BUDGET_SPENT",
            "The policy's observations for the day are spent.",
        ),
    }
}

/// A verdict that proves nothing, as the owner reads it.
fn unproven(verdict: Verdict, correlation: &str) -> Response {
    let (status, code, message) = match verdict {
        Verdict::Verified => return unavailable(correlation),
        Verdict::Absent => (
            StatusCode::CONFLICT,
            "SITE_VERIFICATION_ABSENT",
            "Nothing is published where the challenge asks.",
        ),
        Verdict::Mismatch => (
            StatusCode::CONFLICT,
            "SITE_VERIFICATION_MISMATCH",
            "What is published there is not this challenge's token.",
        ),
        Verdict::Expired => (
            StatusCode::CONFLICT,
            "SITE_VERIFICATION_EXPIRED",
            "The challenge has expired. Ask for a new one.",
        ),
        Verdict::Consumed => (
            StatusCode::CONFLICT,
            "SITE_VERIFICATION_CONSUMED",
            "The challenge was used or replaced. Ask for a new one.",
        ),
        Verdict::WrongTarget => (
            StatusCode::CONFLICT,
            "SITE_VERIFICATION_WRONG_TARGET",
            "The challenge is for another name or place than the site's.",
        ),
        Verdict::Unavailable => (
            StatusCode::BAD_GATEWAY,
            "SITE_VERIFICATION_UNAVAILABLE",
            "The challenge could not be read. Nothing was decided.",
        ),
    };
    refuse(status, code, message, correlation)
}

fn invalid(correlation: &str) -> Response {
    refuse(
        StatusCode::BAD_REQUEST,
        "SITE_REQUEST_INVALID",
        "The request is not a valid request for this site route.",
        correlation,
    )
}

/// The store's answer as the owner reads it: `done` gives the status and body.
fn answer<T>(
    outcome: Outcome<T>,
    correlation: &str,
    done: impl FnOnce(T) -> (StatusCode, Value),
) -> Response {
    match outcome {
        Ok(Ok(value)) => {
            let (status, body) = done(value);
            finish((status, Json(body)).into_response(), correlation)
        }
        Ok(Err(refusal)) => refused(refusal, correlation),
        Err(_) => unavailable(correlation),
    }
}

/// The signed-in owner, and the site the path names in a shape a site's id has.
async fn owner(
    assets: &Assets,
    headers: &HeaderMap,
    asset_id: &str,
    correlation: &str,
) -> Result<Caller, Response> {
    let who = caller(assets, headers, correlation).await?;
    if is_lower_uuid(asset_id) {
        Ok(who)
    } else {
        Err(refused(Refused::Unknown, correlation))
    }
}

/// The refusal where this deployment reads no site (production's state): a
/// challenge could never be verified nor a check read, so none is issued,
/// recorded or charged, and the owner is told which it is.
fn checks_off(assets: &Assets, correlation: &str) -> Option<Response> {
    (!assets.sites.probe.reads()).then(|| {
        refuse(
            StatusCode::CONFLICT,
            "SITE_CHECKS_OFF",
            "This deployment does not read sites, so control cannot be proven and nothing can be observed.",
            correlation,
        )
    })
}

fn body_of<T: for<'de> Deserialize<'de>>(body: &Bytes) -> Option<T> {
    serde_json::from_slice(body).ok()
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RegisterBody {
    kind: String,
    target: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ChallengeBody {
    method: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct PolicyBody {
    classes: Vec<String>,
    interval_seconds: u32,
    daily_budget: u32,
    lifetime_seconds: u32,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ObserveBody {
    class: String,
}

async fn list(State(assets): State<Assets>, headers: HeaderMap) -> Response {
    let correlation = mint_correlation_id();
    let who = match caller(&assets, &headers, &correlation).await {
        Ok(who) => who,
        Err(response) => return response,
    };
    answer(
        assets.store.sites(&who.principal, &who.workspace).await,
        &correlation,
        |sites| {
            let checks = if assets.sites.probe.reads() {
                "on"
            } else {
                "off"
            };
            (StatusCode::OK, json!({ "checks": checks, "sites": sites }))
        },
    )
}

async fn register(State(assets): State<Assets>, headers: HeaderMap, body: Bytes) -> Response {
    let correlation = mint_correlation_id();
    let who = match caller(&assets, &headers, &correlation).await {
        Ok(who) => who,
        Err(response) => return response,
    };
    let Some((kind, target)) = body_of::<RegisterBody>(&body)
        .and_then(|asked| Some((SiteKind::from_text(&asked.kind)?, asked.target)))
    else {
        return invalid(&correlation);
    };
    answer(
        assets
            .store
            .register_site(
                &who.principal,
                &who.workspace,
                kind,
                &target,
                assets.sites.policy,
                &correlation,
            )
            .await,
        &correlation,
        |site| (StatusCode::CREATED, json!({ "site": site })),
    )
}

async fn read(
    State(assets): State<Assets>,
    headers: HeaderMap,
    Path(asset_id): Path<String>,
) -> Response {
    let correlation = mint_correlation_id();
    let who = match owner(&assets, &headers, &asset_id, &correlation).await {
        Ok(who) => who,
        Err(response) => return response,
    };
    answer(
        assets
            .store
            .site(&who.principal, &who.workspace, &asset_id)
            .await,
        &correlation,
        |site| (StatusCode::OK, json!({ "site": site })),
    )
}

async fn remove(
    State(assets): State<Assets>,
    headers: HeaderMap,
    Path(asset_id): Path<String>,
) -> Response {
    let correlation = mint_correlation_id();
    let who = match owner(&assets, &headers, &asset_id, &correlation).await {
        Ok(who) => who,
        Err(response) => return response,
    };
    answer(
        assets
            .store
            .remove_site(&who.principal, &who.workspace, &asset_id, &correlation)
            .await,
        &correlation,
        |()| (StatusCode::OK, json!({ "state": "removed" })),
    )
}

/// Issues a challenge with a fresh token and answers its instructions. The
/// token is in this answer only: the store keeps its digest, and nothing logs it.
async fn challenge(
    State(assets): State<Assets>,
    headers: HeaderMap,
    Path(asset_id): Path<String>,
    body: Bytes,
) -> Response {
    let correlation = mint_correlation_id();
    let who = match owner(&assets, &headers, &asset_id, &correlation).await {
        Ok(who) => who,
        Err(response) => return response,
    };
    if let Some(off) = checks_off(&assets, &correlation) {
        return off;
    }
    let Some(method) =
        body_of::<ChallengeBody>(&body).and_then(|asked| Method::from_text(&asked.method))
    else {
        return invalid(&correlation);
    };
    let Some(token) = codec::random_value(32) else {
        return unavailable(&correlation);
    };
    answer(
        assets
            .store
            .issue_challenge(
                &who.principal,
                &who.workspace,
                &asset_id,
                method,
                &token,
                &correlation,
            )
            .await,
        &correlation,
        |issued| {
            let instructions = match issued.instructions {
                Instructions::DnsTxt { name, value } => json!({ "name": name, "value": value }),
                Instructions::HttpsWellKnown { url, body } => json!({ "url": url, "body": body }),
            };
            (
                StatusCode::CREATED,
                json!({
                    "challengeId": issued.challenge_id,
                    "method": issued.method.as_str(),
                    "expiresAt": issued.expires_at,
                    "instructions": instructions,
                }),
            )
        },
    )
}

/// Reads the site's open challenge where it says, and records the verdict.
async fn verify(
    State(assets): State<Assets>,
    headers: HeaderMap,
    Path(asset_id): Path<String>,
) -> Response {
    let correlation = mint_correlation_id();
    let who = match owner(&assets, &headers, &asset_id, &correlation).await {
        Ok(who) => who,
        Err(response) => return response,
    };
    if let Some(off) = checks_off(&assets, &correlation) {
        return off;
    }
    let open = match assets
        .store
        .open_challenge(&who.principal, &who.workspace, &asset_id)
        .await
    {
        Ok(Ok(Some(open))) => open,
        Ok(Ok(None)) => {
            return refuse(
                StatusCode::CONFLICT,
                "SITE_CHALLENGE_REQUIRED",
                "Ask for a challenge first.",
                &correlation,
            );
        }
        Ok(Err(refusal)) => return refused(refusal, &correlation),
        Err(_) => return unavailable(&correlation),
    };
    let evidence = probe::challenge(
        assets.sites.probe.as_ref(),
        open.method,
        &open.target,
        &open.challenge_id,
    )
    .await;
    match assets
        .store
        .verify_site(&open.challenge_id, &evidence, &correlation)
        .await
    {
        Ok(Ok(Verdict::Verified)) => answer(
            assets
                .store
                .site(&who.principal, &who.workspace, &asset_id)
                .await,
            &correlation,
            |site| {
                (
                    StatusCode::OK,
                    json!({ "verdict": "verified", "site": site }),
                )
            },
        ),
        Ok(Ok(verdict)) => unproven(verdict, &correlation),
        Ok(Err(refusal)) => refused(refusal, &correlation),
        Err(_) => unavailable(&correlation),
    }
}

async fn approve(
    State(assets): State<Assets>,
    headers: HeaderMap,
    Path(asset_id): Path<String>,
    body: Bytes,
) -> Response {
    let correlation = mint_correlation_id();
    let who = match owner(&assets, &headers, &asset_id, &correlation).await {
        Ok(who) => who,
        Err(response) => return response,
    };
    let Some((asked, classes)) = body_of::<PolicyBody>(&body).and_then(|asked| {
        let classes = asked
            .classes
            .iter()
            .map(|class| Class::from_text(class))
            .collect::<Option<Vec<_>>>()?;
        Some((asked, classes))
    }) else {
        return invalid(&correlation);
    };
    let terms = Terms {
        classes: &classes,
        interval_seconds: asked.interval_seconds,
        daily_budget: asked.daily_budget,
        lifetime_seconds: asked.lifetime_seconds,
    };
    answer(
        assets
            .store
            .approve_policy(
                &who.principal,
                &who.workspace,
                &asset_id,
                &terms,
                &correlation,
            )
            .await,
        &correlation,
        |site| (StatusCode::OK, json!({ "site": site })),
    )
}

async fn revoke(
    State(assets): State<Assets>,
    headers: HeaderMap,
    Path(asset_id): Path<String>,
) -> Response {
    let correlation = mint_correlation_id();
    let who = match owner(&assets, &headers, &asset_id, &correlation).await {
        Ok(who) => who,
        Err(response) => return response,
    };
    answer(
        assets
            .store
            .revoke_policy(&who.principal, &who.workspace, &asset_id, &correlation)
            .await,
        &correlation,
        |site| (StatusCode::OK, json!({ "site": site })),
    )
}

/// Admits one observation of the site's own name, reads it through the
/// probe, and records the bounded result, or that nothing could be read.
async fn observe(
    State(assets): State<Assets>,
    headers: HeaderMap,
    Path(asset_id): Path<String>,
    body: Bytes,
) -> Response {
    let correlation = mint_correlation_id();
    let who = match owner(&assets, &headers, &asset_id, &correlation).await {
        Ok(who) => who,
        Err(response) => return response,
    };
    if let Some(off) = checks_off(&assets, &correlation) {
        return off;
    }
    let Some(class) =
        body_of::<ObserveBody>(&body).and_then(|asked| Class::from_text(&asked.class))
    else {
        return invalid(&correlation);
    };
    // The owner's read: another workspace's site, or a caller who is not its owner, stops here.
    let site = match assets
        .store
        .site(&who.principal, &who.workspace, &asset_id)
        .await
    {
        Ok(Ok(site)) => site,
        Ok(Err(refusal)) => return refused(refusal, &correlation),
        Err(_) => return unavailable(&correlation),
    };
    let Some(ticket) = codec::random_value(32) else {
        return unavailable(&correlation);
    };
    let admitted = match assets
        .store
        .admit_observation(
            &who.workspace,
            &asset_id,
            class,
            &site.target,
            &ticket,
            &correlation,
        )
        .await
    {
        Ok(Ok(admitted)) => admitted,
        Ok(Err(refusal)) => return refused(refusal, &correlation),
        Err(_) => return unavailable(&correlation),
    };
    let observed = probe::observe(assets.sites.probe.as_ref(), class, &admitted.target).await;
    let (state, result) = match &observed {
        Observed::Recorded(value) => ("recorded", value.clone()),
        Observed::Unavailable => ("unavailable", Value::Null),
    };
    match assets
        .store
        .record_observation(&ticket, &observed, &correlation)
        .await
    {
        Ok(Ok(())) => finish(
            Json(json!({
                "observationId": admitted.observation_id,
                "class": class.as_str(),
                "state": state,
                "result": result,
            }))
            .into_response(),
            &correlation,
        ),
        // The probe's result is bounded already; a store that finds it out of range has nothing to keep.
        // The observation stays admitted until the site's next admission ends it as abandoned.
        Ok(Err(Refused::OutOfRange)) | Err(_) => unavailable(&correlation),
        Ok(Err(refusal)) => refused(refusal, &correlation),
    }
}

pub fn routes(assets: Assets) -> Router {
    Router::new()
        .route(
            &format!("{PREFIX}/sites"),
            get(list)
                .post(register)
                .layer(DefaultBodyLimit::max(BODY_LIMIT_BYTES)),
        )
        .route(
            &format!("{PREFIX}/sites/{{asset_id}}"),
            get(read).delete(remove),
        )
        .route(
            &format!("{PREFIX}/sites/{{asset_id}}/challenge"),
            post(challenge).layer(DefaultBodyLimit::max(BODY_LIMIT_BYTES)),
        )
        .route(&format!("{PREFIX}/sites/{{asset_id}}/verify"), post(verify))
        .route(
            &format!("{PREFIX}/sites/{{asset_id}}/policy"),
            post(approve)
                .delete(revoke)
                .layer(DefaultBodyLimit::max(BODY_LIMIT_BYTES)),
        )
        .route(
            &format!("{PREFIX}/sites/{{asset_id}}/observe"),
            post(observe).layer(DefaultBodyLimit::max(BODY_LIMIT_BYTES)),
        )
        .with_state(assets)
}
