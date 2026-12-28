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
//! and records what came back; `.../observations?class=` is what was tried
//! before, a page at a time; `DELETE` removes the site. The list says whether
//! this deployment reads sites (`checks`); where it does not, a challenge, a
//! verification and an observation are refused `SITE_CHECKS_OFF`, and no
//! check of a site is due.
//!
//! The store decides each step in its own transaction (`nv_authority::site`
//! for the rules), and nothing is read from a site before the step that
//! counts the read has committed. The plane's own steps run in the store's
//! system scope for the caller by name: one who is not the workspace's owner
//! is refused when the read is asked for, and again when its answer is
//! recorded. The session itself is decided again before what was read is
//! shown, so one that ended meanwhile is not shown it.
//!
//! A read may last seconds, so reads have places of their own
//! ([`READS_AT_ONCE`]), fewer than the plane's requests have: sites that
//! answer slowly never keep every other route from being served.

use std::sync::Arc;

use axum::body::Bytes;
use axum::extract::{DefaultBodyLimit, Path, RawQuery, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use nv_authority::public_read::{Approval, MAX_APPROVAL_BYTES, Purpose};
use nv_authority::session::is_lower_uuid;
use nv_authority::site::{
    Class, Denial, Instructions, Method, Policy, Refusal, SiteKind, TargetRefusal, Terms, Verdict,
};
use nv_authority_pg::activity::Cursor;
use nv_authority_pg::assets::{Outcome, Refused};
use nv_authority_pg::sites::{MAX_HISTORY, Observed, Reservation, SiteView, Totals};
use nv_github::codec;
use serde::Deserialize;
use serde_json::{Value, json};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

use crate::assets::{Caller, Core, PREFIX, caller, finish, refuse, refused, unavailable};
use crate::mint_correlation_id;
use crate::probe::{self, Disabled, Fixture, Loopback, Public, SiteProbe};

/// The largest request body a site route reads.
pub const BODY_LIMIT_BYTES: usize = 4096;

/// The most reads of sites the plane has under way at once, whoever asked:
/// its requests have 16 places (`Limits::concurrency`), so most stay free.
pub const READS_AT_ONCE: usize = 6;

/// The deployment's verification capability and the names it accepts.
#[derive(Debug, Clone)]
pub struct Sites {
    pub probe: Arc<dyn SiteProbe>,
    /// A customer's public names only, or a local lab's testing names too.
    pub policy: Policy,
    /// The places of the reads under way, shared by every route's copy.
    reads: Arc<Semaphore>,
}

impl Sites {
    #[must_use]
    pub fn new(probe: Arc<dyn SiteProbe>, policy: Policy) -> Self {
        Self {
            probe,
            policy,
            reads: Arc::new(Semaphore::new(READS_AT_ONCE)),
        }
    }

    /// Whether this deployment reads `target` for `purpose` now: any site its
    /// probe reaches, or, where an operator's approval says which, only those.
    pub(crate) fn permits(&self, target: &str, purpose: Purpose) -> bool {
        self.probe.approval().map_or_else(
            || self.probe.reads(),
            |approval| approval.allows(target, purpose, probe::now()),
        )
    }

    /// What this deployment reads of `target` now, by name.
    fn reads_of(&self, target: &str) -> Vec<&'static str> {
        Purpose::ALL
            .into_iter()
            .filter(|purpose| self.permits(target, *purpose))
            .map(Purpose::as_str)
            .collect()
    }

    /// Everything an operator's approval lets this deployment read now, each a
    /// name and a purpose; `None` where no approval says which.
    pub(crate) fn approved(&self) -> Option<Vec<(String, Purpose)>> {
        let approval = self.probe.approval()?;
        let each = |target: &String| {
            let target = target.clone();
            Purpose::ALL.map(move |purpose| (target.clone(), purpose))
        };
        let all = approval.targets().iter().flat_map(each);
        Some(
            all.filter(|(target, purpose)| self.permits(target, *purpose))
                .collect(),
        )
    }

    /// A place among the reads under way, held until the read is recorded.
    pub(crate) fn place(&self) -> Option<OwnedSemaphorePermit> {
        Arc::clone(&self.reads).try_acquire_owned().ok()
    }
}

/// What the site routes need. It holds no provider, so no site route can ask
/// one, and a deployment without a GitHub App serves them all.
#[derive(Debug, Clone)]
pub struct SitePlane {
    core: Core,
    pub(crate) sites: Sites,
}

impl SitePlane {
    /// The routes over `core`, whose store counts no more reads of sites in a
    /// day than an operator's approval allows.
    #[must_use]
    pub fn new(mut core: Core, sites: Sites) -> Self {
        if let Some(approval) = sites.probe.approval() {
            core.store = core.store.reading_at_most(approval.daily_reads);
        }
        Self { core, sites }
    }
}

impl std::ops::Deref for SitePlane {
    type Target = Core;

    fn deref(&self) -> &Core {
        &self.core
    }
}

impl Default for Sites {
    /// Production's: nothing is read, and only public names are sites.
    fn default() -> Self {
        Self::new(Arc::new(Disabled), Policy::Customer)
    }
}

/// The sites of a deployment that reads no public one, from `NV_SITE_PROBE`
/// (`disabled`, the default; `fixture`; or `loopback`),
/// `NV_SITE_PROBE_LOOPBACK_PORT` (loopback's port, and only loopback's) and
/// `NV_SITE_PROBE_FIXTURES` (fixture's file of scenarios, and only
/// fixture's). A fixture or loopback probe serves a local lab, which accepts
/// the testing names; production refuses both, and either variable, as it
/// refuses the dependency lookup base. `public` is [`public`]'s.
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
            port_number(port).ok_or("NV_SITE_PROBE_LOOPBACK_PORT must be a port number")?,
        )),
        ("disabled" | "fixture" | "loopback", ..) => {
            return Err(
                "NV_SITE_PROBE_LOOPBACK_PORT goes with NV_SITE_PROBE=loopback only, and NV_SITE_PROBE_FIXTURES with fixture only"
                    .to_owned(),
            );
        }
        _ => return Err("NV_SITE_PROBE must be disabled, fixture or loopback".to_owned()),
    };
    Ok(Sites::new(probe, Policy::LocalLab))
}

/// What a deployment that reads public sites is given, every part of it
/// needed: a deployment is never made to read by one setting alone.
#[derive(Debug, Clone, Copy, Default)]
pub struct PublicSettings<'a> {
    /// The prober's loopback port, `NV_SITE_PUBLIC_PORT`.
    pub port: Option<&'a str>,
    /// The secret shared with it, from the file `NV_SITE_PUBLIC_SECRET_FILE` names.
    pub secret: Option<&'a str>,
    /// The operator's approval, from the file `NV_SITE_PUBLIC_APPROVAL_FILE` names.
    pub approval: Option<&'a str>,
    /// The origin this deployment is served at, `NV_PUBLIC_ORIGIN`.
    pub origin: Option<&'a str>,
}

/// The sites of a deployment whose `NV_SITE_PROBE` is `public`: read through
/// the site prober, for the names an approval lists and no other, and taking a
/// customer's public names only, in production and outside it alike.
///
/// # Errors
///
/// Any part missing or malformed, or an approval for another deployment.
pub fn public(settings: PublicSettings<'_>) -> Result<Sites, String> {
    let port = settings
        .port
        .and_then(port_number)
        .ok_or("NV_SITE_PUBLIC_PORT must be the prober's port number")?;
    let secret = settings
        .secret
        .filter(|secret| secret.len() >= 32)
        .ok_or("NV_SITE_PUBLIC_SECRET_FILE must hold at least 32 characters")?;
    let approval = settings
        .approval
        .filter(|text| text.len() <= MAX_APPROVAL_BYTES)
        .ok_or("NV_SITE_PUBLIC_APPROVAL_FILE must hold an approval")?;
    let approval: Approval = serde_json::from_str(approval)
        .map_err(|problem| format!("the approval of public site checks is refused: {problem}"))?;
    if settings.origin != Some(approval.origin.as_str()) {
        return Err(
            "the approval of public site checks is for another NV_PUBLIC_ORIGIN than this deployment's"
                .to_owned(),
        );
    }
    let probe = Public::new(port, secret, approval);
    Ok(Sites::new(Arc::new(probe), Policy::Customer))
}

/// A port as decimal digits, not 0.
fn port_number(text: &str) -> Option<u16> {
    Some(text)
        .filter(|text| text.bytes().all(|b| b.is_ascii_digit()))
        .and_then(|text| text.parse::<u16>().ok())
        .filter(|port| *port > 0)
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
        Refusal::DailyLimit => (
            StatusCode::TOO_MANY_REQUESTS,
            "SITE_DAILY_LIMIT",
            "The workspace has registered sites, asked for challenges and approved policies as often as it may in a day. Try again tomorrow.",
        ),
        Refusal::VerificationUnderWay => (
            StatusCode::CONFLICT,
            "SITE_VERIFICATION_UNDER_WAY",
            "That name is being read already. Try again in a moment.",
        ),
        Refusal::VerificationLimit => (
            StatusCode::TOO_MANY_REQUESTS,
            "SITE_VERIFICATION_LIMIT",
            "That name, or the workspace's names together, were read for proofs as often as a day allows. Try again tomorrow.",
        ),
        Refusal::ReadsUnderWay => (
            StatusCode::TOO_MANY_REQUESTS,
            "SITE_READS_UNDER_WAY",
            "As many sites are being read as may be at once. Nothing was read or counted. Try again in a moment.",
        ),
        Refusal::ReadLimit => (
            StatusCode::TOO_MANY_REQUESTS,
            "SITE_READ_LIMIT",
            "That name, this workspace or this deployment has been read as often as it may be for now. Nothing was read. Try again later.",
        ),
        Refusal::Suspended => (
            StatusCode::FORBIDDEN,
            "SITE_SUSPENDED",
            "The operator of this deployment has suspended reads of this site. Nothing was read. Ask the operator.",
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
    assets: &SitePlane,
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

/// The refusal where this deployment does not read the site for `purpose`: it
/// reads none (production's state), or an operator's approval says which and
/// this one is not among them. A challenge could never be verified nor a check
/// read, so none is issued, recorded or charged, and the owner is told so
/// before they publish anything.
async fn checks_off(
    assets: &SitePlane,
    who: &Caller,
    asset_id: &str,
    purpose: Purpose,
    correlation: &str,
) -> Option<Response> {
    // Which site it is matters only where an approval names some of them.
    let reads = if assets.sites.probe.approval().is_none() {
        assets.sites.probe.reads()
    } else {
        let site = assets.store.site(&who.principal, &who.workspace, asset_id);
        match site.await {
            Ok(Ok(site)) => assets.sites.permits(&site.target, purpose),
            Ok(Err(refusal)) => return Some(refused(refusal, correlation)),
            Err(_) => return Some(unavailable(correlation)),
        }
    };
    (!reads).then(|| {
        refuse(
            StatusCode::CONFLICT,
            "SITE_CHECKS_OFF",
            "This deployment does not read this site, or not this check of it. Nothing was read or counted.",
            correlation,
        )
    })
}

/// A place among the reads under way, held until the read is recorded: the
/// refusal when there is none, before anything is counted.
fn place(assets: &SitePlane, correlation: &str) -> Result<OwnedSemaphorePermit, Response> {
    assets
        .sites
        .place()
        .ok_or_else(|| refused(Refused::Site(Refusal::ReadsUnderWay), correlation))
}

/// The refusal when the session no longer admits `who`, decided again after a
/// read: what the read brought back is the caller's only while they are.
async fn still(
    assets: &SitePlane,
    headers: &HeaderMap,
    who: &Caller,
    correlation: &str,
) -> Result<(), Response> {
    let now = caller(assets, headers, correlation).await?;
    if now.principal == who.principal && now.workspace == who.workspace {
        Ok(())
    } else {
        Err(refused(Refused::NotOwner, correlation))
    }
}

/// The site as this deployment can keep to it: what it reads of it, and no
/// check it does not read is due, now or later.
fn shown(assets: &SitePlane, mut site: SiteView) -> SiteView {
    site.reads = assets.sites.reads_of(&site.target);
    for check in &mut site.checks {
        if !site.reads.contains(&check.class.as_str()) {
            check.due = false;
            check.next_due = None;
        }
    }
    site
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
    /// Reads nobody asks for one by one: only when the owner says so.
    #[serde(default)]
    scheduled: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ObserveBody {
    class: String,
}

async fn list(State(assets): State<SitePlane>, headers: HeaderMap) -> Response {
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
            let sites: Vec<SiteView> = sites.into_iter().map(|site| shown(&assets, site)).collect();
            let totals = Totals::of(&sites);
            (
                StatusCode::OK,
                json!({ "checks": checks, "sites": sites, "totals": totals }),
            )
        },
    )
}

async fn register(State(assets): State<SitePlane>, headers: HeaderMap, body: Bytes) -> Response {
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
        |site| (StatusCode::CREATED, json!({ "site": shown(&assets, site) })),
    )
}

async fn read(
    State(assets): State<SitePlane>,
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
        |site| (StatusCode::OK, json!({ "site": shown(&assets, site) })),
    )
}

/// The page of a site's history a query asks for: its `class`, and `before`
/// (a cursor the plane gave) and `limit` (1 to [`MAX_HISTORY`]) when it says
/// them. Each at most once; anything else, or a value out of shape, refuses.
fn history_page(raw: Option<&str>) -> Option<(Class, Option<Cursor>, Option<i64>)> {
    let (mut class, mut before, mut limit) = (None, None, None);
    for (key, value) in form_urlencoded::parse(raw.unwrap_or_default().as_bytes()) {
        let taken = match key.as_ref() {
            "class" => class.replace(Class::from_text(&value)?).is_some(),
            "before" => before.replace(Cursor::parse(&value)?).is_some(),
            "limit" => limit
                .replace(
                    value
                        .parse::<i64>()
                        .ok()
                        .filter(|n| (1..=MAX_HISTORY).contains(n) && !value.starts_with('+'))?,
                )
                .is_some(),
            _ => return None,
        };
        if taken {
            return None;
        }
    }
    Some((class?, before, limit))
}

/// What was tried of one class of a site, newest first, a page at a time.
async fn history(
    State(assets): State<SitePlane>,
    headers: HeaderMap,
    Path(asset_id): Path<String>,
    RawQuery(raw): RawQuery,
) -> Response {
    let correlation = mint_correlation_id();
    let who = match owner(&assets, &headers, &asset_id, &correlation).await {
        Ok(who) => who,
        Err(response) => return response,
    };
    let Some((class, before, limit)) = history_page(raw.as_deref()) else {
        return invalid(&correlation);
    };
    answer(
        assets
            .store
            .site_history(
                &who.principal,
                &who.workspace,
                &asset_id,
                class,
                before,
                limit,
            )
            .await,
        &correlation,
        |page| (StatusCode::OK, json!(page)),
    )
}

async fn remove(
    State(assets): State<SitePlane>,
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
    State(assets): State<SitePlane>,
    headers: HeaderMap,
    Path(asset_id): Path<String>,
    body: Bytes,
) -> Response {
    let correlation = mint_correlation_id();
    let who = match owner(&assets, &headers, &asset_id, &correlation).await {
        Ok(who) => who,
        Err(response) => return response,
    };
    let proof = Purpose::ControlProof;
    if let Some(off) = checks_off(&assets, &who, &asset_id, proof, &correlation).await {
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

/// Reads the site's open challenge where it says, once it is reserved and
/// counted, and records the verdict.
async fn verify(
    State(assets): State<SitePlane>,
    headers: HeaderMap,
    Path(asset_id): Path<String>,
) -> Response {
    let correlation = mint_correlation_id();
    let who = match owner(&assets, &headers, &asset_id, &correlation).await {
        Ok(who) => who,
        Err(response) => return response,
    };
    let proof = Purpose::ControlProof;
    if let Some(off) = checks_off(&assets, &who, &asset_id, proof, &correlation).await {
        return off;
    }
    let _place = match place(&assets, &correlation) {
        Ok(place) => place,
        Err(response) => return response,
    };
    let open = match assets
        .store
        .reserve_verification(&who.principal, &who.workspace, &asset_id, &correlation)
        .await
    {
        Ok(Ok(Reservation::Read(open))) => open,
        Ok(Ok(Reservation::Ended(verdict))) => return unproven(verdict, &correlation),
        Ok(Ok(Reservation::NoChallenge)) => {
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
    let verdict = match assets
        .store
        .verify_site(&open.challenge_id, open.read, &evidence, &correlation)
        .await
    {
        Ok(Ok(verdict)) => verdict,
        Ok(Err(refusal)) => return refused(refusal, &correlation),
        Err(_) => return unavailable(&correlation),
    };
    if let Err(response) = still(&assets, &headers, &who, &correlation).await {
        return response;
    }
    if verdict != Verdict::Verified {
        return unproven(verdict, &correlation);
    }
    answer(
        assets
            .store
            .site(&who.principal, &who.workspace, &asset_id)
            .await,
        &correlation,
        |site| {
            (
                StatusCode::OK,
                json!({ "verdict": "verified", "site": shown(&assets, site) }),
            )
        },
    )
}

async fn approve(
    State(assets): State<SitePlane>,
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
        scheduled: asked.scheduled,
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
        |site| (StatusCode::OK, json!({ "site": shown(&assets, site) })),
    )
}

async fn revoke(
    State(assets): State<SitePlane>,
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
        |site| (StatusCode::OK, json!({ "site": shown(&assets, site) })),
    )
}

/// Admits one observation of the site's own name, reads it through the
/// probe, and records the bounded result, or that nothing could be read.
async fn observe(
    State(assets): State<SitePlane>,
    headers: HeaderMap,
    Path(asset_id): Path<String>,
    body: Bytes,
) -> Response {
    let correlation = mint_correlation_id();
    let who = match owner(&assets, &headers, &asset_id, &correlation).await {
        Ok(who) => who,
        Err(response) => return response,
    };
    let Some(class) =
        body_of::<ObserveBody>(&body).and_then(|asked| Class::from_text(&asked.class))
    else {
        return invalid(&correlation);
    };
    let look = Purpose::Observe(class);
    if let Some(off) = checks_off(&assets, &who, &asset_id, look, &correlation).await {
        return off;
    }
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
    let _place = match place(&assets, &correlation) {
        Ok(place) => place,
        Err(response) => return response,
    };
    let admitted = match assets
        .store
        .admit_observation(
            &who.principal,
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
        Ok(Ok(())) => {}
        // The probe's result is bounded already; a store that finds it out of range has nothing to keep.
        // The observation stays admitted until the site's next admission ends it as abandoned.
        Ok(Err(Refused::OutOfRange)) | Err(_) => return unavailable(&correlation),
        Ok(Err(refusal)) => return refused(refusal, &correlation),
    }
    if let Err(response) = still(&assets, &headers, &who, &correlation).await {
        return response;
    }
    finish(
        Json(json!({
            "observationId": admitted.observation_id,
            "class": class.as_str(),
            "state": state,
            "result": result,
        }))
        .into_response(),
        &correlation,
    )
}

pub fn routes(assets: SitePlane) -> Router {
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
        .route(
            &format!("{PREFIX}/sites/{{asset_id}}/observations"),
            get(history),
        )
        .with_state(assets)
}
