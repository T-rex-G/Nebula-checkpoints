//! The connected-asset routes (NX-4, ADR-112): a workspace owner connects a
//! GitHub App installation, sees its repositories, selects the ones the
//! workspace may read, verifies the connection again, and ends it; GitHub's
//! signed events narrow what a connection grants.
//!
//! One authority per step. The session decides who is asking (the authority
//! store, read only); the asset store decides, in its own transaction, that
//! the principal is an owner of the workspace and records what happened;
//! `nv_authority::connection` decides what the provider's answers must say.
//! An installation id the browser carries is a claim: it binds only when the
//! user GitHub vouches for (through the PKCE-protected code exchange) can
//! reach it, and the app's own view of it passes every check.
//!
//! Nothing here returns, logs or stores a provider credential: the user's
//! token lives for one request, and installation tokens stay in the adapter.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use axum::body::Bytes;
use axum::extract::{DefaultBodyLimit, Path, RawQuery, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use nv_authority::connection::{
    self, BranchMove, ConnectionState, Delivery, DeliveryRefusal, Expected, LISTING_PERMISSIONS,
    MintedScope, ProviderEvent, ProviderFailure, Refusal as ProviderRefusal, RepositoryIdentity,
};
use nv_authority::session::{Instant, SessionValue};
use nv_authority::workspace::WorkspaceDecision;
use nv_authority_pg::assets::{
    AssetStore, EventOutcome, FlowStart, Observation, Refused, RepositoryFacts,
};
use nv_authority_pg::watch::{Push, Taken};
use nv_authority_pg::{AuthorityStore, StoreError};
use nv_contracts::envelope::{CORRELATION_HEADER, FailureFacts, public_error_body};
use nv_github::{Github, GithubError, codec};
use serde_json::{Value, json};

use crate::authority::read_cookie;
use crate::mint_correlation_id;
use crate::provider::{RepositoryProvider, failure_of};

pub const PREFIX: &str = "/api/assets/v1";
/// Where the browser lands after a flow, with its outcome.
pub const LANDING: &str = "/workspace/management/integrations";
/// The most a webhook delivery may be.
pub const WEBHOOK_LIMIT_BYTES: usize = 1024 * 1024;
const FLOW_SECONDS: u32 = 600;
/// The query parameter that marks a setup or callback request resumed on this origin.
const RESUMED: &str = "resumed";

/// A repository token's place: workspace, repository identity, epoch.
type TokenKey = (String, RepositoryIdentity, u64);

/// The master key of the credential fingerprints a scan publishes (ADR-120).
/// It stays here: no answer or log line carries it, its `Debug` says nothing
/// of it, and a worker is lent only the key derived from it for the asset it
/// scans, so one asset's fingerprints say nothing of another's.
#[derive(Clone)]
pub(crate) struct ScanSecretKey(Arc<str>);

impl std::fmt::Debug for ScanSecretKey {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("ScanSecretKey([redacted])")
    }
}

impl ScanSecretKey {
    /// Which master this is, in eight hexadecimal characters: another one
    /// makes other fingerprints, and what is published says whose they are.
    pub(crate) fn id(&self) -> String {
        let mut id = codec::keyed_hex(self.0.as_bytes(), b"nv.scan-secret.id.v1");
        id.truncate(8);
        id
    }

    /// The key lent for one asset of one workspace.
    pub(crate) fn for_asset(&self, workspace: &str, asset: &str) -> String {
        codec::keyed_hex(
            self.0.as_bytes(),
            format!("nv.scan-secret.v1\0{workspace}\0{asset}").as_bytes(),
        )
    }
}

/// The halves of the connected-asset routes a deployment serves: neither where
/// no asset database is connected.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Serves {
    pub repositories: bool,
    pub sites: bool,
}

impl Serves {
    /// What `NV_NATIVE_ASSETS_SERVES` names, in one of its three spellings; both
    /// halves where an asset database is `connected` and nothing is named. An
    /// absent GitHub App never turns repositories off: only this setting does.
    ///
    /// # Errors
    ///
    /// Any other value, or one where no asset database is connected.
    pub fn configured(connected: bool, named: Option<&str>) -> Result<Self, String> {
        let (repositories, sites) = match (connected, named) {
            (false, None) => (false, false),
            (true, None | Some("repositories,sites")) => (true, true),
            (true, Some("repositories")) => (true, false),
            (true, Some("sites")) => (false, true),
            (false, Some(_)) => {
                return Err(
                    "NV_NATIVE_ASSETS_SERVES needs NV_NATIVE_ASSETS_DATABASE_URL".to_owned(),
                );
            }
            (true, Some(_)) => {
                return Err(
                    "NV_NATIVE_ASSETS_SERVES must be sites, repositories or repositories,sites"
                        .to_owned(),
                );
            }
        };
        Ok(Self {
            repositories,
            sites,
        })
    }
}

/// What every asset route needs, whichever half it is of: who is asking, and
/// the store that decides. It names no provider.
#[derive(Debug, Clone)]
pub struct Core {
    pub sessions: AuthorityStore,
    pub cookie: &'static str,
    pub store: AssetStore,
}

impl Core {
    /// Whether a write found the schema moved from this build's: the plane
    /// serving these routes is to stop, and not start again on it.
    #[must_use]
    pub fn schema_moved(&self) -> tokio::sync::watch::Receiver<bool> {
        self.store.schema_moved()
    }
}

/// What the repository half's routes need.
#[derive(Debug, Clone)]
pub struct Assets {
    pub core: Core,
    pub github: Github,
    /// The origin GitHub sends the browser back to, as the app is registered.
    pub public_origin: String,
    pub(crate) issuer: Arc<str>,
    /// Repository tokens by workspace, repository identity (provider, issuer,
    /// installation, repository) and epoch: a moved epoch or another
    /// workspace never meets an earlier token.
    tokens: Arc<Mutex<HashMap<TokenKey, nv_github::InstallationToken>>>,
    /// The digest of the secret a scan worker presents; no worker routes without it.
    pub(crate) worker_digest: Option<Arc<str>>,
    /// The key of the scans' credential fingerprints; no credential pass without it.
    pub(crate) scan_secrets: Option<ScanSecretKey>,
    /// The Uranus ruleset digest a worker must declare, when the deployment pins one.
    pub(crate) ruleset_pin: Option<Arc<str>>,
    /// The outbound client for dependency lookups, when the deployment allows them (ADR-114).
    pub(crate) lookups: Option<crate::lookups::Lookups>,
    /// Whether the operator lets repositories be scanned on their own (ADR-123).
    automatic: bool,
}

impl std::ops::Deref for Assets {
    type Target = Core;

    fn deref(&self) -> &Core {
        &self.core
    }
}

impl Assets {
    #[must_use]
    pub fn new(core: Core, github: Github, public_origin: String) -> Self {
        let issuer = github.issuer().into();
        Self {
            core,
            github,
            public_origin,
            issuer,
            tokens: Arc::default(),
            worker_digest: None,
            scan_secrets: None,
            ruleset_pin: None,
            lookups: None,
            automatic: true,
        }
    }

    /// Whether repositories their owners had followed are scanned on their own,
    /// as [`crate::repo_watch::allowed`] reads it from the deployment's setting.
    #[must_use]
    pub fn with_automatic_scans(mut self, allowed: bool) -> Self {
        self.automatic = allowed;
        self
    }

    /// Whether this deployment looks at what is followed: the operator lets it,
    /// and it takes scan workers at all. Whether one runs is the queue's to say.
    pub(crate) fn makes_looks(&self) -> bool {
        self.automatic && self.worker_digest.is_some()
    }

    /// Lets the plane ask the dependency sources the owner consents to (ADR-114).
    #[must_use]
    pub fn with_lookups(mut self, lookups: crate::lookups::Lookups) -> Self {
        self.lookups = Some(lookups);
        self
    }

    /// Admits only workers that declare this Uranus ruleset digest (ADR-113).
    #[must_use]
    pub fn with_ruleset_pin(mut self, digest: &str) -> Self {
        self.ruleset_pin = Some(digest.into());
        self
    }

    /// Lets scan workers that present `secret` reach the broker (ADR-113).
    #[must_use]
    pub fn with_worker_secret(mut self, secret: &str) -> Self {
        self.worker_digest = Some(codec::sha256_hex(secret.as_bytes()).into());
        self
    }

    /// Lets a scan publish credential findings under fingerprints keyed by
    /// `key`, which must outlive every deploy: another key makes every
    /// fingerprint another one (ADR-120).
    #[must_use]
    pub fn with_scan_secret_key(mut self, key: &str) -> Self {
        self.scan_secrets = Some(ScanSecretKey(key.into()));
        self
    }

    /// The identity of a repository the store holds by GitHub's ids, under
    /// this deployment's provider and issuer.
    pub(crate) fn identity(
        &self,
        installation: u64,
        repository: u64,
    ) -> Result<RepositoryIdentity, ProviderFailure> {
        self.github
            .identity(&installation.to_string(), &repository.to_string())
            .ok_or(ProviderFailure::Configuration)
    }

    /// The adapter's credential for one repository (for GitHub, a token with
    /// exactly `contents: read` and `metadata: read`, held to what was asked),
    /// reused while it has more than two minutes left. It never leaves this
    /// process.
    pub(crate) async fn repository_token(
        &self,
        workspace: &str,
        identity: &RepositoryIdentity,
        epoch: u64,
    ) -> Result<nv_github::InstallationToken, ProviderFailure> {
        let key = (workspace.to_owned(), identity.clone(), epoch);
        let now = now_micros();
        if let Ok(mut held) = self.tokens.lock() {
            held.retain(|_, token| token.scope.expires_at_micros > now.saturating_add(120_000_000));
            if let Some(token) = held.get(&key) {
                return Ok(token.clone());
            }
        }
        let token = self
            .github
            .credential(identity, Instant::from_micros(now))
            .await?;
        if let Ok(mut held) = self.tokens.lock() {
            held.insert(key, token.clone());
        }
        Ok(token)
    }

    fn callback_uri(&self) -> String {
        format!("{}{PREFIX}/connections/github/callback", self.public_origin)
    }
}

/// A refusal in the server's public envelope, never cached.
pub(crate) fn refuse(
    status: StatusCode,
    code: &'static str,
    message: &'static str,
    correlation: &str,
) -> Response {
    let body = public_error_body(
        &FailureFacts {
            message: Some(message),
            code: Some(code),
            ..FailureFacts::default()
        },
        Some(correlation),
        mint_correlation_id,
    );
    finish((status, Json(body)).into_response(), correlation)
}

pub(crate) fn finish(mut response: Response, correlation: &str) -> Response {
    let headers = response.headers_mut();
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    if let Ok(value) = HeaderValue::from_str(correlation) {
        headers.insert(CORRELATION_HEADER, value);
    }
    response
}

pub(crate) fn unavailable(correlation: &str) -> Response {
    refuse(
        StatusCode::SERVICE_UNAVAILABLE,
        "ASSETS_UNAVAILABLE",
        "Connected assets are unavailable right now.",
        correlation,
    )
}

#[allow(clippy::too_many_lines)] // an answer for each refusal
pub(crate) fn refused(refusal: Refused, correlation: &str) -> Response {
    let (status, code, message) = match refusal {
        Refused::NotOwner => (
            StatusCode::FORBIDDEN,
            "ASSET_OWNER_ONLY",
            "Only the workspace's owner can do that.",
        ),
        Refused::Unknown => (
            StatusCode::NOT_FOUND,
            "ASSET_NOT_FOUND",
            "Not found in this workspace.",
        ),
        Refused::ClaimedElsewhere => (
            StatusCode::CONFLICT,
            "ASSET_CLAIMED",
            "That installation is connected to another workspace.",
        ),
        Refused::FlowInvalid => (
            StatusCode::BAD_REQUEST,
            "ASSET_FLOW_INVALID",
            "That connection attempt is no longer valid. Start again.",
        ),
        Refused::NotVerified => (
            StatusCode::CONFLICT,
            "ASSET_NOT_VERIFIED",
            "The connection is not verified.",
        ),
        Refused::Changed => (
            StatusCode::CONFLICT,
            "ASSET_CHANGED",
            "The connection changed while GitHub was asked. Verify it again.",
        ),
        Refused::KeyReused => (
            StatusCode::CONFLICT,
            "SCAN_KEY_REUSED",
            "That request's key already names a scan of another repository.",
        ),
        Refused::OutOfRange => (
            StatusCode::BAD_REQUEST,
            "FINDING_DECISION_INVALID",
            "An accepted risk lapses on a day after today and within a year.",
        ),
        Refused::AuthorityChanged => (
            StatusCode::CONFLICT,
            "SCAN_REFUSED",
            "The repository's authority changed while the scan was requested. Ask again.",
        ),
        Refused::QueueFull => (
            StatusCode::TOO_MANY_REQUESTS,
            "SCAN_QUEUE_FULL",
            "This workspace has as many scans queued or running as it may. Ask again once one finishes or is cancelled.",
        ),
        Refused::NotSelected => (
            StatusCode::CONFLICT,
            "WATCH_NOT_SELECTED",
            "Only the owner who selected this repository can turn on its automatic scans, while it is selected.",
        ),
        Refused::NotWatched => (
            StatusCode::CONFLICT,
            "WATCH_NOT_ON",
            "This repository's automatic scans are off or have ended. Turn them on first.",
        ),
        Refused::WatchesFull => (
            StatusCode::CONFLICT,
            "WATCH_LIMIT",
            "This workspace has automatic scans on for as many repositories as it may. Turn them off for one first.",
        ),
        Refused::RecordsFull => (
            StatusCode::CONFLICT,
            "ASSURANCE_RECORDS_LIMIT",
            "This repository has as many qualification records of this kind as it may ever have: 250 that a builder signed, and 250 that nobody did. None is taken away for another, so no further one of this kind can be added here.",
        ),
        Refused::ChecksFull => (
            StatusCode::CONFLICT,
            "ASSURANCE_CHECKS_LIMIT",
            "The records of this repository claim 100 different checks at most that a builder signed, and 100 that nobody did. A check keeps its key from one build to the next: a key with a build's number in it is another check each time.",
        ),
        Refused::RecordAhead => (
            StatusCode::BAD_REQUEST,
            "ASSURANCE_RECORD_AHEAD",
            "The record says that it was observed in the future.",
        ),
        Refused::ClaimedSigned => (
            StatusCode::CONFLICT,
            "ASSURANCE_RECORD_UNSIGNED",
            "A signed record claims one of these checks for this repository. One that nobody signed takes its place only where it is of a later time and says worse. Hand in a signed one, or leave that check out.",
        ),
        Refused::TrustChanged => (
            StatusCode::CONFLICT,
            "PROVENANCE_TRUST_CHANGED",
            "Which builders are trusted changed while this was checked. Hand it in again.",
        ),
        Refused::ProofStale => (
            StatusCode::CONFLICT,
            "ASSET_PROOF_STALE",
            "Verify the connection again first.",
        ),
        Refused::NotListed => (
            StatusCode::CONFLICT,
            "ASSET_NOT_LISTED",
            "GitHub no longer lists that repository for the installation.",
        ),
        Refused::Site(refusal) => crate::sites::refusal_of(refusal),
    };
    refuse(status, code, message, correlation)
}

/// Where the browser goes when a flow ends, with no detail but its outcome. It
/// is sent there whatever that is, so the request's own line tells nothing of
/// it, and the outcome is written here.
fn land(outcome: &str, correlation: &str) -> Response {
    tracing::info!(
        outcome,
        reference = correlation,
        "a connection came back from GitHub"
    );
    let mut response = StatusCode::SEE_OTHER.into_response();
    if let Ok(location) = HeaderValue::from_str(&format!("{LANDING}?connection={outcome}")) {
        response.headers_mut().insert(header::LOCATION, location);
    }
    finish(response, correlation)
}

/// GitHub sends the browser to the setup and callback addresses from its own
/// site, and a browser does not send a `SameSite=Strict` cookie on a
/// navigation another site began. A request that carries no account cookie
/// and was not resumed yet is answered with a page of this origin that loads
/// the same address again, marked resumed: a navigation this origin begins,
/// which carries the cookie. A resumed request without it lands refused, so
/// the page never loops. The page sends nowhere but this route's own address,
/// and the query it repeats is escaped and travels no further than it came.
fn resume(
    path: &str,
    raw: Option<&str>,
    headers: &HeaderMap,
    cookie: &str,
    correlation: &str,
) -> Option<Response> {
    let resumed =
        form_urlencoded::parse(raw.unwrap_or_default().as_bytes()).any(|(key, _)| key == RESUMED);
    if resumed || read_cookie(headers, cookie).is_some_and(|value| !value.is_empty()) {
        return None;
    }
    let target = match raw.filter(|raw| !raw.is_empty()) {
        Some(raw) => format!("{path}?{raw}&{RESUMED}=1"),
        None => format!("{path}?{RESUMED}=1"),
    };
    let escaped = target
        .chars()
        .fold(String::with_capacity(target.len()), |mut kept, c| {
            match c {
                '&' => kept.push_str("&amp;"),
                '<' => kept.push_str("&lt;"),
                '>' => kept.push_str("&gt;"),
                '"' => kept.push_str("&quot;"),
                '\'' => kept.push_str("&#39;"),
                other => kept.push(other),
            }
            kept
        });
    let page = format!(
        "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\"><meta name=\"referrer\" content=\"no-referrer\"><meta http-equiv=\"refresh\" content=\"0;url={escaped}\"><title>Continuing</title></head><body><p>Continuing with GitHub&hellip;</p></body></html>"
    );
    let mut response = (StatusCode::OK, page).into_response();
    let fixed = [
        (header::CONTENT_TYPE, "text/html; charset=utf-8"),
        (header::CACHE_CONTROL, "no-store"),
        (header::REFERRER_POLICY, "no-referrer"),
        (
            header::CONTENT_SECURITY_POLICY,
            "default-src 'none'; frame-ancestors 'none'",
        ),
    ];
    for (name, value) in fixed {
        response
            .headers_mut()
            .insert(name, HeaderValue::from_static(value));
    }
    Some(finish(response, correlation))
}

fn go(location: &str, correlation: &str) -> Response {
    let mut response = StatusCode::SEE_OTHER.into_response();
    match HeaderValue::from_str(location) {
        Ok(value) => {
            response.headers_mut().insert(header::LOCATION, value);
            finish(response, correlation)
        }
        Err(_) => unavailable(correlation),
    }
}

/// The signed-in owner a request comes from: principal, workspace, and the
/// session's binding for a flow (its lineage when it has one, else its value's
/// digest, hashed again so no session value is stored).
pub(crate) struct Caller {
    pub(crate) principal: String,
    pub(crate) workspace: String,
    binding: String,
}

pub(crate) async fn caller(
    core: &Core,
    headers: &HeaderMap,
    correlation: &str,
) -> Result<Caller, Response> {
    let value = read_cookie(headers, core.cookie)
        .filter(|value| !value.is_empty())
        .and_then(|bytes| String::from_utf8(bytes).ok());
    let decision = core.sessions.decide(value.as_deref()).await;
    let signed_out = || {
        refuse(
            StatusCode::UNAUTHORIZED,
            "ACCOUNT_SIGNED_OUT",
            "Sign in to continue.",
            correlation,
        )
    };
    match decision {
        Ok(WorkspaceDecision::Admitted(grant)) => {
            let parsed = value
                .as_deref()
                .and_then(SessionValue::parse)
                .ok_or_else(signed_out)?;
            let seed = parsed
                .lineage()
                .map_or_else(|| parsed.digest(), str::to_owned);
            Ok(Caller {
                principal: grant.stamp.principal_id.clone(),
                workspace: grant.stamp.workspace_id.clone(),
                binding: codec::sha256_hex(format!("nv-asset-flow:{seed}").as_bytes()),
            })
        }
        Ok(WorkspaceDecision::Reverify(_)) => Err(refuse(
            StatusCode::UNAUTHORIZED,
            "ACCOUNT_REVERIFY",
            "Confirm your sign-in to continue.",
            correlation,
        )),
        Ok(_) => Err(signed_out()),
        Err(_) => Err(unavailable(correlation)),
    }
}

pub(crate) fn now_micros() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |since| {
            i64::try_from(since.as_micros()).unwrap_or(i64::MAX)
        })
}

/// Asks GitHub what the installation is (the adapter's authority proof) and
/// which repositories it lists, and judges the answer against the
/// permissions GitHub names: the observation the store records.
pub(crate) async fn look(
    assets: &Assets,
    installation_id: u64,
    account: Option<u64>,
    user: Option<u64>,
    source: &'static str,
) -> Result<Observation, ProviderFailure> {
    let installation = assets
        .github
        .authority(&installation_id.to_string())
        .await?;
    let expected = Expected {
        app_id: assets.github.config().app_id,
        installation_id,
        account_id: account,
        // Only a connect names its user: that user must administer the account.
        administrator: user,
    };
    let judged = connection::judge_against(
        &installation,
        &expected,
        assets.github.required_permissions(),
    );
    let mut seen = Observation {
        installation_id,
        account_id: installation.account_id,
        account_login: installation.account_login.clone(),
        account_kind: installation.account_kind.as_str(),
        repository_selection: installation.selection.as_str(),
        permissions: serde_json::to_string(&installation.permissions)
            .map_err(|_| ProviderFailure::Malformed)?,
        state: ConnectionState::Verified,
        reason: "verified",
        provider_user: user,
        repositories: None,
        source,
    };
    if let Err(refusal) = judged {
        seen.state = ConnectionState::Failed;
        seen.reason = refusal.reason();
        return Ok(seen);
    }
    let token = assets
        .github
        .installation_token(installation_id, &LISTING_PERMISSIONS, None)
        .await
        .map_err(failure_of)?;
    let minted = MintedScope {
        permissions: token.scope.permissions.clone(),
        repositories: token.scope.repositories.clone(),
        expires_at: Instant::from_micros(token.scope.expires_at_micros),
    };
    if !connection::token_holds(
        &LISTING_PERMISSIONS,
        None,
        &minted,
        Instant::from_micros(now_micros()),
    ) {
        seen.state = ConnectionState::Failed;
        seen.reason = "token_scope_mismatch";
        return Ok(seen);
    }
    let listed = assets
        .github
        .repositories(&token)
        .await
        .map_err(failure_of)?;
    seen.repositories = Some(
        listed
            .into_iter()
            .map(|repository| RepositoryFacts {
                provider_repository_id: repository.id,
                full_name: repository.full_name,
                default_branch: repository.default_branch,
                private: repository.private,
            })
            .collect(),
    );
    Ok(seen)
}

async fn overview(State(assets): State<Assets>, headers: HeaderMap) -> Response {
    let correlation = mint_correlation_id();
    let who = match caller(&assets, &headers, &correlation).await {
        Ok(who) => who,
        Err(response) => return response,
    };
    match assets.store.overview(&who.principal, &who.workspace).await {
        Ok(Ok(overview)) => finish(
            Json(json!({
                "provider": { "name": "github", "app": assets.github.config().app_slug },
                "connections": overview.connections,
                "repositories": overview.repositories,
            }))
            .into_response(),
            &correlation,
        ),
        Ok(Err(refusal)) => refused(refusal, &correlation),
        Err(_) => unavailable(&correlation),
    }
}

/// A page of activity as the query asks for it: `before` (a cursor the plane
/// gave), `limit` (1 to 200), and filters `stage` (a stage code), `decision`
/// (`allow`, `deny` or `record`), `assetId` and `scanId` (lowercase UUIDs).
/// Each at most once; anything else, or a value out of shape, refuses.
fn activity_page(raw: Option<&str>) -> Option<nv_authority_pg::activity::Page> {
    use nv_authority_pg::activity::{Cursor, MAX_EVENTS, Page};
    let code = |text: &str| {
        (1..=64).contains(&text.len())
            && text.as_bytes().first().is_some_and(u8::is_ascii_lowercase)
            && text
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
    };
    let mut page = Page::default();
    for (key, value) in form_urlencoded::parse(raw.unwrap_or_default().as_bytes()) {
        let value = value.into_owned();
        let slot_taken = match key.as_ref() {
            "before" => page.before.replace(Cursor::parse(&value)?).is_some(),
            "limit" => page
                .limit
                .replace(
                    value
                        .parse::<i64>()
                        .ok()
                        .filter(|n| (1..=MAX_EVENTS).contains(n) && !value.starts_with('+'))?,
                )
                .is_some(),
            "stage" if code(&value) => page.stage.replace(value).is_some(),
            "decision" if matches!(value.as_str(), "allow" | "deny" | "record") => {
                page.decision.replace(value).is_some()
            }
            "assetId" if nv_authority::session::is_lower_uuid(&value) => {
                page.asset_id.replace(value).is_some()
            }
            "scanId" if nv_authority::session::is_lower_uuid(&value) => {
                page.scan_id.replace(value).is_some()
            }
            _ => return None,
        };
        if slot_taken {
            return None;
        }
    }
    Some(page)
}

/// The cursor a reader follows from, when that is all the query says.
fn activity_after(raw: Option<&str>) -> Option<nv_authority_pg::activity::Cursor> {
    let text = raw?.strip_prefix("after=")?;
    nv_authority_pg::activity::Cursor::parse(text)
}

/// The workspace's recorded decisions for its owner, a page at a time: newest
/// first, or, with `after` and nothing else, what was recorded since then,
/// oldest first. No principal, correlation, authority or connection id
/// leaves the plane.
async fn activity(
    State(core): State<Core>,
    headers: HeaderMap,
    RawQuery(raw): RawQuery,
) -> Response {
    let correlation = mint_correlation_id();
    let who = match caller(&core, &headers, &correlation).await {
        Ok(who) => who,
        Err(response) => return response,
    };
    if let Some(after) = activity_after(raw.as_deref()) {
        return match core
            .store
            .activity_since(&who.principal, &who.workspace, after)
            .await
        {
            Ok(Ok(since)) => finish(Json(since).into_response(), &correlation),
            Ok(Err(refusal)) => refused(refusal, &correlation),
            Err(_) => unavailable(&correlation),
        };
    }
    let Some(page) = activity_page(raw.as_deref()) else {
        return refuse(
            StatusCode::BAD_REQUEST,
            "ACTIVITY_REQUEST_INVALID",
            "Ask for activity before a cursor the service gave, at most 200 at a time, by stage, decision, repository or scan.",
            &correlation,
        );
    };
    match core
        .store
        .activity_page(&who.principal, &who.workspace, page)
        .await
    {
        Ok(Ok(activity)) => finish(Json(activity).into_response(), &correlation),
        Ok(Err(refusal)) => refused(refusal, &correlation),
        Err(_) => unavailable(&correlation),
    }
}

async fn start(State(assets): State<Assets>, headers: HeaderMap) -> Response {
    let correlation = mint_correlation_id();
    let who = match caller(&assets, &headers, &correlation).await {
        Ok(who) => who,
        Err(response) => return response,
    };
    let Some(state) = codec::random_value(32) else {
        return unavailable(&correlation);
    };
    let digest = codec::sha256_hex(state.as_bytes());
    let begun = assets
        .store
        .start_flow(
            &who.principal,
            &who.workspace,
            &FlowStart {
                digest: &digest,
                flow: "install",
                issuer: &assets.issuer,
                binding: &who.binding,
                installation_id: None,
                verifier: None,
            },
            FLOW_SECONDS,
        )
        .await;
    match begun {
        Ok(Ok(())) => finish(
            Json(json!({ "location": assets.github.config().install_url(&state) })).into_response(),
            &correlation,
        ),
        Ok(Err(refusal)) => refused(refusal, &correlation),
        Err(_) => unavailable(&correlation),
    }
}

/// A query's parameters; one named twice is ambiguous and reads as absent.
fn query_of(raw: Option<&str>) -> HashMap<String, String> {
    let mut found: HashMap<String, Option<String>> = HashMap::new();
    for (key, value) in form_urlencoded::parse(raw.unwrap_or_default().as_bytes()) {
        found
            .entry(key.into_owned())
            .and_modify(|kept| *kept = None)
            .or_insert_with(|| Some(value.into_owned()));
    }
    found
        .into_iter()
        .filter_map(|(key, value)| value.map(|value| (key, value)))
        .collect()
}

fn query_u64(query: &HashMap<String, String>, key: &str) -> Option<u64> {
    query
        .get(key)
        .filter(|text| (1..=19).contains(&text.len()) && text.bytes().all(|b| b.is_ascii_digit()))
        .and_then(|text| text.parse().ok())
        .filter(|id| *id > 0)
}

fn query_token<'a>(query: &'a HashMap<String, String>, key: &str) -> Option<&'a str> {
    query.get(key).map(String::as_str).filter(|text| {
        (1..=512).contains(&text.len())
            && text
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    })
}

/// GitHub's setup URL: the install state is consumed, and the browser goes
/// on to authorise as the installing user, with a new state that names the
/// installation the redirect claimed and a PKCE verifier kept server-side.
async fn setup(
    State(assets): State<Assets>,
    headers: HeaderMap,
    RawQuery(raw): RawQuery,
) -> Response {
    let correlation = mint_correlation_id();
    let query = query_of(raw.as_deref());
    if let Some(page) = resume(
        &format!("{PREFIX}/connections/github/setup"),
        raw.as_deref(),
        &headers,
        assets.cookie,
        &correlation,
    ) {
        return page;
    }
    let Ok(who) = caller(&assets, &headers, &correlation).await else {
        return land("refused", &correlation);
    };
    let Some(state) = query_token(&query, "state") else {
        return land("refused", &correlation);
    };
    let digest = codec::sha256_hex(state.as_bytes());
    match assets
        .store
        .consume_flow(
            &who.principal,
            &who.workspace,
            &digest,
            "install",
            &who.binding,
        )
        .await
    {
        Ok(Ok(_)) => {}
        Ok(Err(refusal)) => {
            let _ = assets
                .store
                .record(
                    Some(&who.workspace),
                    "connect",
                    "deny",
                    refusal.reason(),
                    &correlation,
                    Some(&who.principal),
                    None,
                    None,
                )
                .await;
            return land("refused", &correlation);
        }
        Err(_) => return land("unavailable", &correlation),
    }
    if query.get("setup_action").map(String::as_str) == Some("request") {
        return land("requested", &correlation);
    }
    let Some(installation_id) = query_u64(&query, "installation_id") else {
        return land("refused", &correlation);
    };
    let (Some(next), Some(verifier)) = (codec::random_value(32), codec::random_value(32)) else {
        return land("unavailable", &correlation);
    };
    let next_digest = codec::sha256_hex(next.as_bytes());
    let begun = assets
        .store
        .start_flow(
            &who.principal,
            &who.workspace,
            &FlowStart {
                digest: &next_digest,
                flow: "authorize",
                issuer: &assets.issuer,
                binding: &who.binding,
                installation_id: Some(installation_id),
                verifier: Some(&verifier),
            },
            FLOW_SECONDS,
        )
        .await;
    match begun {
        Ok(Ok(())) => go(
            &assets.github.config().authorize_url(
                &next,
                &codec::pkce_challenge(&verifier),
                &assets.callback_uri(),
            ),
            &correlation,
        ),
        _ => land("unavailable", &correlation),
    }
}

/// GitHub's callback: the authorize state is consumed, the code exchanged
/// (with the flow's verifier) for the user's token, and the installation the
/// flow named binds only if that user reaches it and the app's view passes.
#[allow(clippy::too_many_lines)] // one flow, each refusal at the step that finds it
async fn callback(
    State(assets): State<Assets>,
    headers: HeaderMap,
    RawQuery(raw): RawQuery,
) -> Response {
    let correlation = mint_correlation_id();
    let query = query_of(raw.as_deref());
    if let Some(page) = resume(
        &format!("{PREFIX}/connections/github/callback"),
        raw.as_deref(),
        &headers,
        assets.cookie,
        &correlation,
    ) {
        return page;
    }
    let Ok(who) = caller(&assets, &headers, &correlation).await else {
        return land("refused", &correlation);
    };
    let (Some(state), Some(code)) = (query_token(&query, "state"), query_token(&query, "code"))
    else {
        return land("refused", &correlation);
    };
    let digest = codec::sha256_hex(state.as_bytes());
    let deny = |reason: &'static str| {
        let (assets, who, correlation) = (
            assets.clone(),
            (who.principal.clone(), who.workspace.clone()),
            correlation.clone(),
        );
        async move {
            let _ = assets
                .store
                .record(
                    Some(&who.1),
                    "connect",
                    "deny",
                    reason,
                    &correlation,
                    Some(&who.0),
                    None,
                    None,
                )
                .await;
            // An account that is not the user's own is the one refusal trying again cannot change.
            let outcome = if reason == ProviderRefusal::AccountNotAdministered.reason() {
                "account"
            } else {
                "refused"
            };
            land(outcome, &correlation)
        }
    };
    let (installation_id, verifier) = match assets
        .store
        .consume_flow(
            &who.principal,
            &who.workspace,
            &digest,
            "authorize",
            &who.binding,
        )
        .await
    {
        Ok(Ok((Some(id), Some(verifier)))) => (id, verifier),
        Ok(_) => return deny(Refused::FlowInvalid.reason()).await,
        Err(_) => return land("unavailable", &correlation),
    };
    // What stands for this installation here before GitHub is asked: its
    // answer is recorded only if nothing was written to it meanwhile.
    let expected = match assets
        .store
        .binding_revision(
            &who.principal,
            &who.workspace,
            &assets.issuer,
            installation_id,
        )
        .await
    {
        Ok(Ok(expected)) => expected,
        Ok(Err(refusal)) => return deny(refusal.reason()).await,
        Err(_) => return land("unavailable", &correlation),
    };
    let user = match assets
        .github
        .exchange_code(code, &verifier, &assets.callback_uri())
        .await
    {
        Ok(user) => user,
        Err(error) => return deny(error.code()).await,
    };
    let reached = async {
        let id = assets.github.user_id(&user).await?;
        Ok::<_, GithubError>((
            id,
            assets.github.user_reaches(&user, installation_id).await?,
        ))
    }
    .await;
    drop(user);
    let provider_user = match reached {
        Ok((id, true)) => id,
        Ok((_, false)) => return deny(ProviderRefusal::NotUsersInstallation.reason()).await,
        Err(error) => return deny(error.code()).await,
    };
    let seen = match look(
        &assets,
        installation_id,
        None,
        Some(provider_user),
        "connect",
    )
    .await
    {
        Ok(seen) => seen,
        Err(error) => return deny(error.code()).await,
    };
    // Nothing is recorded for it: a record would hold the installation against its own account.
    if seen.reason == ProviderRefusal::AccountNotAdministered.reason() {
        return deny(seen.reason).await;
    }
    let passed = seen.state == ConnectionState::Verified;
    match assets
        .store
        .bind(
            &who.principal,
            &who.workspace,
            &assets.issuer,
            expected,
            seen,
            &correlation,
        )
        .await
    {
        Ok(Ok(_)) if passed => land("connected", &correlation),
        Ok(Ok(_)) => land("held", &correlation),
        Ok(Err(refusal)) => deny(refusal.reason()).await,
        Err(_) => land("unavailable", &correlation),
    }
}

async fn verify(
    State(assets): State<Assets>,
    headers: HeaderMap,
    Path(connection_id): Path<String>,
) -> Response {
    let correlation = mint_correlation_id();
    let who = match caller(&assets, &headers, &correlation).await {
        Ok(who) => who,
        Err(response) => return response,
    };
    if !nv_authority::session::is_lower_uuid(&connection_id) {
        return refused(Refused::Unknown, &correlation);
    }
    let facts = match assets
        .store
        .connection(&who.principal, &who.workspace, &connection_id)
        .await
    {
        Ok(Ok(facts)) if facts.state != ConnectionState::Revoked => facts,
        Ok(Ok(_)) => return refused(Refused::Unknown, &correlation),
        Ok(Err(refusal)) => return refused(refusal, &correlation),
        Err(_) => return unavailable(&correlation),
    };
    let seen = match look(
        &assets,
        facts.installation_id,
        Some(facts.account_id),
        None,
        "verify",
    )
    .await
    {
        Ok(seen) => seen,
        // The installation is gone, or the app may no longer read it: the connection cannot stand.
        Err(
            ProviderFailure::NotFound | ProviderFailure::Unauthorized | ProviderFailure::Forbidden,
        ) => {
            return match assets
                .store
                .fence(
                    Some((&who.principal, &who.workspace)),
                    &connection_id,
                    "installation_unreachable",
                    &correlation,
                )
                .await
            {
                Ok(Ok(())) => refuse(
                    StatusCode::CONFLICT,
                    "ASSET_INSTALLATION_UNREACHABLE",
                    "GitHub no longer lets the app reach that installation.",
                    &correlation,
                ),
                Ok(Err(refusal)) => refused(refusal, &correlation),
                Err(_) => unavailable(&correlation),
            };
        }
        Err(error) => {
            let _ = assets
                .store
                .record(
                    Some(&who.workspace),
                    "verify",
                    "deny",
                    error.code(),
                    &correlation,
                    Some(&who.principal),
                    Some(&connection_id),
                    None,
                )
                .await;
            return refuse(
                StatusCode::BAD_GATEWAY,
                "PROVIDER_UNAVAILABLE",
                "GitHub could not be asked right now. Try again.",
                &correlation,
            );
        }
    };
    let state = seen.state;
    let reason = seen.reason;
    match assets
        .store
        .record_verification(
            Some((&who.principal, &who.workspace)),
            &connection_id,
            facts.revision,
            &assets.issuer,
            seen,
            &correlation,
        )
        .await
    {
        Ok(Ok(())) => finish(
            Json(json!({ "state": state.as_str(), "reason": reason })).into_response(),
            &correlation,
        ),
        Ok(Err(refusal)) => refused(refusal, &correlation),
        Err(_) => unavailable(&correlation),
    }
}

async fn disconnect(
    State(assets): State<Assets>,
    headers: HeaderMap,
    Path(connection_id): Path<String>,
) -> Response {
    let correlation = mint_correlation_id();
    let who = match caller(&assets, &headers, &correlation).await {
        Ok(who) => who,
        Err(response) => return response,
    };
    if !nv_authority::session::is_lower_uuid(&connection_id) {
        return refused(Refused::Unknown, &correlation);
    }
    match assets
        .store
        .disconnect(&who.principal, &who.workspace, &connection_id, &correlation)
        .await
    {
        Ok(Ok(())) => finish(
            Json(json!({ "state": "revoked" })).into_response(),
            &correlation,
        ),
        Ok(Err(refusal)) => refused(refusal, &correlation),
        Err(_) => unavailable(&correlation),
    }
}

async fn select(
    State(assets): State<Assets>,
    headers: HeaderMap,
    Path(asset_id): Path<String>,
) -> Response {
    let correlation = mint_correlation_id();
    let who = match caller(&assets, &headers, &correlation).await {
        Ok(who) => who,
        Err(response) => return response,
    };
    if !nv_authority::session::is_lower_uuid(&asset_id) {
        return refused(Refused::Unknown, &correlation);
    }
    match assets
        .store
        .select(&who.principal, &who.workspace, &asset_id, &correlation)
        .await
    {
        Ok(Ok(authority)) => finish(
            Json(json!({ "authorityId": authority })).into_response(),
            &correlation,
        ),
        Ok(Err(refusal)) => refused(refusal, &correlation),
        Err(_) => unavailable(&correlation),
    }
}

async fn deselect(
    State(assets): State<Assets>,
    headers: HeaderMap,
    Path(asset_id): Path<String>,
) -> Response {
    let correlation = mint_correlation_id();
    let who = match caller(&assets, &headers, &correlation).await {
        Ok(who) => who,
        Err(response) => return response,
    };
    if !nv_authority::session::is_lower_uuid(&asset_id) {
        return refused(Refused::Unknown, &correlation);
    }
    match assets
        .store
        .deselect(&who.principal, &who.workspace, &asset_id, &correlation)
        .await
    {
        Ok(Ok(())) => finish(
            Json(json!({ "selected": false })).into_response(),
            &correlation,
        ),
        Ok(Err(refusal)) => refused(refusal, &correlation),
        Err(_) => unavailable(&correlation),
    }
}

/// Whether a delivery's body has the shape its event header names. The
/// signature covers the body, not the headers: a signed body sent again under
/// another event name must not take that event's effect.
fn shaped(event: &str, payload: &Value) -> bool {
    let has = |key: &str| payload.get(key).is_some();
    let listing = has("repositories_added") || has("repositories_removed");
    match event {
        "installation" => !has("repository") && !listing,
        "installation_repositories" => listing && !has("repository"),
        "repository" => has("repository") && !listing,
        "push" => has("repository") && has("ref") && !listing,
        _ => false,
    }
}

/// The branch a push moved; none for a tag's, or one said in another form.
fn moved(payload: &Value) -> Option<BranchMove> {
    let text = |key: &str| payload.get(key).and_then(Value::as_str);
    let repository = payload.get("repository")?;
    let branch = text("ref")?.strip_prefix("refs/heads/")?;
    // Git names no commit with zeros: a branch made, or deleted.
    let tip = |key: &str| {
        text(key)
            .filter(|id| connection::is_object_id(id) && id.bytes().any(|b| b != b'0'))
            .map(str::to_owned)
    };
    (1..=255)
        .contains(&branch.chars().count())
        .then(|| repository.get("id").and_then(Value::as_u64))
        .flatten()
        .map(|id| BranchMove {
            repository: id.to_string(),
            branch: branch.to_owned(),
            before: tip("before"),
            after: tip("after"),
            occurred_at: repository
                .get("pushed_at")
                .and_then(Value::as_i64)
                .filter(|at| (0..=253_402_300_799).contains(at))
                .map(|at| Instant::from_micros(at.saturating_mul(1_000_000))),
        })
}

/// The event a delivery is, from its header and payload.
pub(crate) fn event_of(event: &str, payload: &Value) -> ProviderEvent {
    if !shaped(event, payload) {
        return ProviderEvent::Other;
    }
    let action = payload
        .get("action")
        .and_then(Value::as_str)
        .unwrap_or_default();
    let ids = |key: &str| -> Vec<u64> {
        payload
            .get(key)
            .and_then(Value::as_array)
            .map_or_else(Vec::new, |items| {
                items
                    .iter()
                    .filter_map(|item| item.get("id").and_then(Value::as_u64))
                    .collect()
            })
    };
    match (event, action) {
        ("installation", "deleted") => ProviderEvent::InstallationDeleted,
        ("installation", "suspend") => ProviderEvent::InstallationSuspended,
        ("installation", "unsuspend") => ProviderEvent::InstallationUnsuspended,
        ("installation", "new_permissions_accepted") => ProviderEvent::PermissionsAccepted,
        ("installation_repositories", "removed") => {
            ProviderEvent::RepositoriesRemoved(ids("repositories_removed"))
        }
        ("installation_repositories", "added") => ProviderEvent::RepositoriesAdded,
        ("repository", "deleted" | "transferred") => payload
            .get("repository")
            .and_then(|repository| repository.get("id"))
            .and_then(Value::as_u64)
            .map_or(ProviderEvent::Other, ProviderEvent::RepositoryGone),
        ("repository", "renamed" | "privatized" | "publicized" | "edited") => {
            ProviderEvent::RepositoryChanged
        }
        ("push", _) => moved(payload).map_or(ProviderEvent::Other, ProviderEvent::BranchMoved),
        _ => ProviderEvent::Other,
    }
}

/// A GitHub delivery, verified and normalised by the adapter (its signature
/// checked on the raw bytes before anything reads them); each delivery id
/// applies once, and only to a live connection of its issuer and installation.
async fn webhook(State(assets): State<Assets>, headers: HeaderMap, body: Bytes) -> Response {
    let correlation = mint_correlation_id();
    let delivery = match assets.github.delivery(&headers, &body) {
        Ok(delivery) => delivery,
        Err(DeliveryRefusal::Unsigned) => {
            return refuse(
                StatusCode::UNAUTHORIZED,
                "WEBHOOK_SIGNATURE",
                "The delivery is not signed.",
                &correlation,
            );
        }
        Err(DeliveryRefusal::Malformed) => {
            return refuse(
                StatusCode::BAD_REQUEST,
                "WEBHOOK_MALFORMED",
                "The delivery is malformed.",
                &correlation,
            );
        }
    };
    // The store holds GitHub's installation ids as integers; an id that is
    // not one names no connection there, so the delivery is recorded unmatched.
    let installation = delivery
        .installation
        .as_deref()
        .and_then(|id| id.parse::<u64>().ok());
    if delivery.kind == "push" {
        return pushed(&assets, &delivery, installation, &correlation).await;
    }
    let effect = connection::effect(ConnectionState::Verified, &delivery.event);
    let applied = assets
        .store
        .apply_event(
            &delivery.key,
            &delivery.issuer,
            &delivery.kind,
            &delivery.action,
            installation,
            &delivery.digest,
            effect,
            &correlation,
        )
        .await;
    if let Ok(outcome) = &applied {
        let became = match outcome {
            EventOutcome::Applied { .. } => "applied",
            EventOutcome::Unmatched => "of no connection here",
            EventOutcome::Duplicate => "seen before",
        };
        taken(&delivery, became, &correlation);
    }
    match applied {
        Ok(EventOutcome::Applied {
            connection_id,
            workspace_id,
            reverify: true,
        }) => {
            reverify(&assets, &workspace_id, &connection_id, &correlation).await;
            finish(StatusCode::ACCEPTED.into_response(), &correlation)
        }
        Ok(_) => finish(StatusCode::ACCEPTED.into_response(), &correlation),
        Err(StoreError::TimedOut | StoreError::Exhausted | StoreError::Unavailable) => {
            unavailable(&correlation)
        }
        Err(_) => refuse(
            StatusCode::INTERNAL_SERVER_ERROR,
            "ASSETS_FAILED",
            "The delivery could not be recorded.",
            &correlation,
        ),
    }
}

/// What became of a delivery whose signature held, under the id that GitHub
/// lists it by. Kind, action and id are of the adapter's own small alphabets,
/// and nothing else of a delivery is written.
fn taken(delivery: &Delivery, became: &'static str, correlation: &str) {
    tracing::info!(
        kind = delivery.kind,
        action = delivery.action,
        delivery = delivery.key,
        became,
        reference = correlation,
        "a delivery was taken"
    );
}

/// A push: written down before it is answered when an owner has pushes of that
/// branch followed, and otherwise kept nowhere but in the log's line. It touches no access, so it
/// is not one of the connection's events: a busy repository must not keep a
/// verification of its installation from being recorded (ADR-123).
async fn pushed(
    assets: &Assets,
    delivery: &Delivery,
    installation: Option<u64>,
    correlation: &str,
) -> Response {
    let (ProviderEvent::BranchMoved(moved), Some(installation)) = (&delivery.event, installation)
    else {
        taken(delivery, "of no branch that moved", correlation);
        return finish(StatusCode::ACCEPTED.into_response(), correlation);
    };
    let push = Push {
        issuer: &delivery.issuer,
        installation,
        delivery: &delivery.key,
        digest: &delivery.digest,
        moved,
    };
    match assets.store.take_push(&push).await {
        Ok(kept) => {
            let became = match kept {
                Taken::Fresh => "written down",
                Taken::Duplicate => "seen before",
                Taken::Unwatched => "of no branch that pushes are taken for",
            };
            taken(delivery, became, correlation);
            finish(StatusCode::ACCEPTED.into_response(), correlation)
        }
        Err(_) => unavailable(correlation),
    }
}

/// A system verification after an event that asks for one, asked once more
/// when another event moved the connection meanwhile. A failure leaves the
/// connection as the event left it (a proof older than a day refuses work) and
/// is recorded: GitHub does not send the event again.
async fn reverify(assets: &Assets, workspace: &str, connection_id: &str, correlation: &str) {
    if let Err(error) = verify_by_system(assets, connection_id, "verify", correlation).await {
        let _ = assets
            .store
            .record(
                Some(workspace),
                "verify",
                "deny",
                error.code(),
                correlation,
                None,
                Some(connection_id),
                None,
            )
            .await;
    }
}

/// Verifies a connection for no one, asked once more when an event moved it
/// meanwhile: whether what GitHub answered was recorded.
pub(crate) async fn verify_by_system(
    assets: &Assets,
    connection_id: &str,
    source: &'static str,
    correlation: &str,
) -> Result<bool, ProviderFailure> {
    for _ in 0..2 {
        let Ok(Ok(facts)) = assets.store.connection_by_system(connection_id).await else {
            return Ok(false);
        };
        let (installation, account) = (facts.installation_id, Some(facts.account_id));
        let seen = look(assets, installation, account, None, source).await?;
        let recorded = assets
            .store
            .record_verification(
                None,
                connection_id,
                facts.revision,
                &assets.issuer,
                seen,
                correlation,
            )
            .await;
        if !matches!(recorded, Ok(Err(Refused::Changed))) {
            return Ok(matches!(recorded, Ok(Ok(()))));
        }
    }
    Ok(false)
}

/// The route both halves share: what the workspace decided, whichever half of
/// its assets it was about.
pub fn shared_routes(core: Core) -> Router {
    Router::new()
        .route(&format!("{PREFIX}/activity"), get(activity))
        .with_state(core)
}

pub fn routes(assets: Assets) -> Router {
    Router::new()
        .route(&format!("{PREFIX}/overview"), get(overview))
        .route(&format!("{PREFIX}/connections/github/start"), post(start))
        .route(&format!("{PREFIX}/connections/github/setup"), get(setup))
        .route(
            &format!("{PREFIX}/connections/github/callback"),
            get(callback),
        )
        .route(
            &format!("{PREFIX}/connections/{{connection_id}}/verify"),
            post(verify),
        )
        .route(
            &format!("{PREFIX}/connections/{{connection_id}}/disconnect"),
            post(disconnect),
        )
        .route(
            &format!("{PREFIX}/repositories/{{asset_id}}/select"),
            post(select),
        )
        .route(
            &format!("{PREFIX}/repositories/{{asset_id}}/deselect"),
            post(deselect),
        )
        .route(
            &format!("{PREFIX}/webhooks/github"),
            post(webhook).layer(DefaultBodyLimit::max(WEBHOOK_LIMIT_BYTES)),
        )
        .with_state(assets)
}

#[cfg(test)]
mod tests {
    use super::{BranchMove, Instant, ProviderEvent, event_of, query_of, query_token, query_u64};
    use serde_json::json;
    use std::collections::HashMap;

    #[test]
    fn deliveries_map_to_provider_events() {
        assert_eq!(
            event_of("installation", &json!({"action": "deleted"})),
            ProviderEvent::InstallationDeleted
        );
        assert_eq!(
            event_of("installation", &json!({"action": "suspend"})),
            ProviderEvent::InstallationSuspended
        );
        assert_eq!(
            event_of(
                "installation_repositories",
                &json!({"action": "removed", "repositories_removed": [{"id": 3}, {"id": 4}]})
            ),
            ProviderEvent::RepositoriesRemoved(vec![3, 4])
        );
        assert_eq!(
            event_of(
                "repository",
                &json!({"action": "transferred", "repository": {"id": 9}})
            ),
            ProviderEvent::RepositoryGone(9)
        );
        assert_eq!(
            event_of(
                "repository",
                &json!({"action": "renamed", "repository": {"id": 9}})
            ),
            ProviderEvent::RepositoryChanged
        );
        assert_eq!(event_of("push", &json!({})), ProviderEvent::Other);
    }

    #[test]
    fn a_push_says_which_branch_moved_and_nothing_else_does() {
        let (old, new) = ("a".repeat(40), "b".repeat(64));
        let push = json!({
            "ref": "refs/heads/feature/x", "before": old, "after": new,
            "repository": {"id": 9, "pushed_at": 1_766_534_400}
        });
        let moved = BranchMove {
            repository: "9".to_owned(),
            branch: "feature/x".to_owned(),
            before: Some(old.clone()),
            after: Some(new),
            occurred_at: Some(Instant::from_micros(1_766_534_400_000_000)),
        };
        assert_eq!(event_of("push", &push), ProviderEvent::BranchMoved(moved));
        // The signature covers the body alone: a push sent again under
        // another event's name takes no effect, nor another event as a push.
        for name in ["repository", "installation", "installation_repositories"] {
            assert_eq!(event_of(name, &push), ProviderEvent::Other, "{name}");
        }
        for other in [
            json!({"action": "deleted", "repository": {"id": 9}}),
            json!({"action": "removed", "repositories_removed": [{"id": 9}]}),
            json!({"ref": "refs/tags/v1", "before": old, "after": old, "repository": {"id": 9}}),
            json!({"ref": "refs/heads/", "repository": {"id": 9}}),
            json!({"ref": format!("refs/heads/{}", "x".repeat(256)), "repository": {"id": 9}}),
            json!({"ref": "refs/heads/main", "repository": {"id": "9"}}),
        ] {
            assert_eq!(event_of("push", &other), ProviderEvent::Other, "{other}");
        }
        // Made and deleted at once: neither tip is a commit; what is not said is not made up.
        let bare = json!({
            "ref": "refs/heads/main", "before": "0".repeat(40), "after": "HEAD",
            "repository": {"id": 9, "pushed_at": "2026-12-24T00:00:00Z"}
        });
        let nothing = BranchMove {
            repository: "9".to_owned(),
            branch: "main".to_owned(),
            before: None,
            after: None,
            occurred_at: None,
        };
        assert_eq!(event_of("push", &bare), ProviderEvent::BranchMoved(nothing));
    }

    #[test]
    fn query_values_are_held_to_their_shape() {
        let query: HashMap<String, String> = [
            ("installation_id", "7"),
            ("bad", "7x"),
            ("zero", "0"),
            ("state", "abc_-1"),
            ("evil", "a&b"),
        ]
        .into_iter()
        .map(|(key, value)| (key.to_owned(), value.to_owned()))
        .collect();
        assert_eq!(query_u64(&query, "installation_id"), Some(7));
        assert_eq!(query_u64(&query, "bad"), None);
        assert_eq!(query_u64(&query, "zero"), None);
        assert_eq!(query_token(&query, "state"), Some("abc_-1"));
        assert_eq!(query_token(&query, "evil"), None);
        let twice = query_of(Some("state=a&state=b&code=c"));
        assert_eq!(
            (query_token(&twice, "state"), query_token(&twice, "code")),
            (None, Some("c"))
        );
    }
}
