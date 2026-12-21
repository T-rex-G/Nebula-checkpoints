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
    self, ConnectionState, Expected, Installation, LISTING_PERMISSIONS, MintedScope, ProviderEvent,
    Refusal as ProviderRefusal,
};
use nv_authority::session::{Instant, SessionValue};
use nv_authority::workspace::WorkspaceDecision;
use nv_authority_pg::assets::{AssetStore, FlowStart, Observation, Refused, RepositoryFacts};
use nv_authority_pg::{AuthorityStore, StoreError};
use nv_contracts::envelope::{CORRELATION_HEADER, FailureFacts, public_error_body};
use nv_github::{Github, GithubError, codec};
use serde_json::{Value, json};

use crate::authority::read_cookie;
use crate::mint_correlation_id;

pub const PREFIX: &str = "/api/assets/v1";
/// Where the browser lands after a flow, with its outcome.
pub const LANDING: &str = "/workspace/management/integrations";
/// The most a webhook delivery may be.
pub const WEBHOOK_LIMIT_BYTES: usize = 1024 * 1024;
const FLOW_SECONDS: u32 = 600;
/// The query parameter that marks a setup or callback request resumed on this origin.
const RESUMED: &str = "resumed";

/// A repository token's place: workspace, installation, repository, epoch.
type TokenKey = (String, u64, u64, u64);

/// What the asset routes need.
#[derive(Debug, Clone)]
pub struct Assets {
    pub sessions: AuthorityStore,
    pub cookie: &'static str,
    pub store: AssetStore,
    pub github: Github,
    /// The origin GitHub sends the browser back to, as the app is registered.
    pub public_origin: String,
    pub(crate) issuer: Arc<str>,
    /// Repository tokens by workspace, installation, repository and epoch:
    /// a moved epoch or another workspace never meets an earlier token.
    tokens: Arc<Mutex<HashMap<TokenKey, nv_github::InstallationToken>>>,
    /// The digest of the secret a scan worker presents; no worker routes without it.
    pub(crate) worker_digest: Option<Arc<str>>,
    /// The Uranus ruleset digest a worker must declare, when the deployment pins one.
    pub(crate) ruleset_pin: Option<Arc<str>>,
    /// The outbound client for dependency lookups, when the deployment allows them (ADR-114).
    pub(crate) lookups: Option<crate::lookups::Lookups>,
    /// Set once a claim finds the schema is not this build's: the plane stops.
    pub(crate) schema_moved: Arc<tokio::sync::watch::Sender<bool>>,
    /// The sites' verification capability and accepted names (mission §6): none read unless the deployment names one.
    pub(crate) sites: crate::sites::Sites,
}

impl Assets {
    #[must_use]
    pub fn new(
        sessions: AuthorityStore,
        cookie: &'static str,
        store: AssetStore,
        github: Github,
        public_origin: String,
    ) -> Self {
        let issuer = connection::issuer_id(github.config().app_id).into();
        Self {
            sessions,
            cookie,
            store,
            github,
            public_origin,
            issuer,
            tokens: Arc::default(),
            worker_digest: None,
            ruleset_pin: None,
            lookups: None,
            schema_moved: Arc::new(tokio::sync::watch::Sender::new(false)),
            sites: crate::sites::Sites::default(),
        }
    }

    /// Whether a claim found the schema moved from this build's: the plane
    /// serving these routes is to stop, and not start again on it.
    #[must_use]
    pub fn schema_moved(&self) -> tokio::sync::watch::Receiver<bool> {
        self.schema_moved.subscribe()
    }

    /// Lets the plane ask the dependency sources the owner consents to (ADR-114).
    #[must_use]
    pub fn with_lookups(mut self, lookups: crate::lookups::Lookups) -> Self {
        self.lookups = Some(lookups);
        self
    }

    /// Reads sites through `sites`' probe, and accepts the names its policy does (mission §6).
    #[must_use]
    pub fn with_sites(mut self, sites: crate::sites::Sites) -> Self {
        self.sites = sites;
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

    /// A token for one repository with exactly `contents: read` and
    /// `metadata: read`, held to what was asked, reused while it has more than
    /// two minutes left. It never leaves this process.
    pub(crate) async fn repository_token(
        &self,
        workspace: &str,
        installation: u64,
        repository: u64,
        epoch: u64,
    ) -> Result<nv_github::InstallationToken, GithubError> {
        let key = (workspace.to_owned(), installation, repository, epoch);
        let now = now_micros();
        if let Ok(mut held) = self.tokens.lock() {
            held.retain(|_, token| token.scope.expires_at_micros > now.saturating_add(120_000_000));
            if let Some(token) = held.get(&key) {
                return Ok(token.clone());
            }
        }
        let token = self
            .github
            .installation_token(
                installation,
                &connection::REQUIRED_PERMISSIONS,
                Some(&[repository]),
            )
            .await?;
        let minted = MintedScope {
            permissions: token.scope.permissions.clone(),
            repositories: token.scope.repositories.clone(),
            expires_at: Instant::from_micros(token.scope.expires_at_micros),
        };
        if !connection::token_holds(
            &connection::REQUIRED_PERMISSIONS,
            Some(&[repository]),
            &minted,
            Instant::from_micros(now),
        ) {
            return Err(GithubError::Malformed);
        }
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

/// Where the browser goes when a flow ends, with no detail but its outcome.
fn land(outcome: &str, correlation: &str) -> Response {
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
    assets: &Assets,
    headers: &HeaderMap,
    correlation: &str,
) -> Result<Caller, Response> {
    let value = read_cookie(headers, assets.cookie)
        .filter(|value| !value.is_empty())
        .and_then(|bytes| String::from_utf8(bytes).ok());
    let decision = assets.sessions.decide(value.as_deref()).await;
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

/// The installation as `nv_authority` reads it, from the adapter's facts.
fn installation_of(facts: &nv_github::InstallationFacts) -> Option<Installation> {
    Some(Installation {
        installation_id: facts.installation_id,
        app_id: facts.app_id,
        account_id: facts.account_id,
        account_login: facts.account_login.clone(),
        account_kind: match facts.account_kind.as_str() {
            "User" => connection::AccountKind::User,
            "Organization" => connection::AccountKind::Organization,
            _ => return None,
        },
        selection: match facts.repository_selection.as_str() {
            "selected" => connection::Selection::Selected,
            "all" => connection::Selection::All,
            _ => return None,
        },
        permissions: facts.permissions.clone(),
        suspended: facts.suspended,
    })
}

/// Asks GitHub what the installation is and which repositories it lists, and
/// judges the answer: the observation the store records.
pub(crate) async fn look(
    assets: &Assets,
    installation_id: u64,
    account: Option<u64>,
    user: Option<u64>,
    source: &'static str,
) -> Result<Observation, GithubError> {
    let facts = assets.github.installation(installation_id).await?;
    let installation = installation_of(&facts).ok_or(GithubError::Malformed)?;
    let expected = Expected {
        app_id: assets.github.config().app_id,
        installation_id,
        account_id: account,
        // Only a connect names its user: that user must administer the account.
        administrator: user,
    };
    let judged = connection::judge(&installation, &expected);
    let mut seen = Observation {
        installation_id,
        account_id: installation.account_id,
        account_login: installation.account_login.clone(),
        account_kind: installation.account_kind.as_str(),
        repository_selection: installation.selection.as_str(),
        permissions: serde_json::to_string(&installation.permissions)
            .map_err(|_| GithubError::Malformed)?,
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
        .await?;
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
    let listed = assets.github.repositories(&token).await?;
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

/// The workspace's recorded decisions, newest first, a page at a time, for
/// its owner: no principal, correlation, authority or connection id leaves
/// the plane.
async fn activity(
    State(assets): State<Assets>,
    headers: HeaderMap,
    RawQuery(raw): RawQuery,
) -> Response {
    let correlation = mint_correlation_id();
    let who = match caller(&assets, &headers, &correlation).await {
        Ok(who) => who,
        Err(response) => return response,
    };
    let Some(page) = activity_page(raw.as_deref()) else {
        return refuse(
            StatusCode::BAD_REQUEST,
            "ACTIVITY_REQUEST_INVALID",
            "Ask for activity before a cursor the service gave, at most 200 at a time, by stage, decision, repository or scan.",
            &correlation,
        );
    };
    match assets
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
            land("refused", &correlation)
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
        Err(GithubError::NotFound | GithubError::Unauthorized | GithubError::Forbidden) => {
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

/// The event a delivery is, from its header and payload.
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
        _ => false,
    }
}

fn event_of(event: &str, payload: &Value) -> ProviderEvent {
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
        _ => ProviderEvent::Other,
    }
}

fn header_text<'a>(headers: &'a HeaderMap, name: &str, max: usize) -> Option<&'a str> {
    headers
        .get(name)
        .and_then(|value| value.to_str().ok())
        .filter(|text| (1..=max).contains(&text.len()))
}

/// A GitHub delivery: its signature is checked on the raw bytes before
/// anything reads them; each delivery id applies once.
async fn webhook(State(assets): State<Assets>, headers: HeaderMap, body: Bytes) -> Response {
    let correlation = mint_correlation_id();
    let signed = header_text(&headers, "x-hub-signature-256", 128)
        .is_some_and(|signature| assets.github.config().webhook_holds(&body, signature));
    if !signed {
        return refuse(
            StatusCode::UNAUTHORIZED,
            "WEBHOOK_SIGNATURE",
            "The delivery is not signed.",
            &correlation,
        );
    }
    let (Some(event), Some(delivery)) = (
        header_text(&headers, "x-github-event", 64),
        header_text(&headers, "x-github-delivery", 64),
    ) else {
        return refuse(
            StatusCode::BAD_REQUEST,
            "WEBHOOK_MALFORMED",
            "The delivery is malformed.",
            &correlation,
        );
    };
    let well_formed = event.bytes().all(|b| b.is_ascii_lowercase() || b == b'_')
        && delivery
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-');
    let Some(payload) = well_formed
        .then(|| serde_json::from_slice::<Value>(&body).ok())
        .flatten()
    else {
        return refuse(
            StatusCode::BAD_REQUEST,
            "WEBHOOK_MALFORMED",
            "The delivery is malformed.",
            &correlation,
        );
    };
    let installation = payload
        .get("installation")
        .and_then(|item| item.get("id"))
        .and_then(Value::as_u64);
    let action: String = payload
        .get("action")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .chars()
        .filter(|c| c.is_ascii_lowercase() || *c == '_')
        .take(64)
        .collect();
    let provider_event = event_of(event, &payload);
    let effect = connection::effect(ConnectionState::Verified, &provider_event);
    let applied = assets
        .store
        .apply_event(
            delivery,
            &assets.issuer,
            event,
            &action,
            installation,
            &codec::sha256_hex(&body),
            effect,
            &correlation,
        )
        .await;
    match applied {
        Ok(nv_authority_pg::assets::EventOutcome::Applied {
            connection_id,
            reverify: true,
            ..
        }) => {
            reverify(&assets, &connection_id, &correlation).await;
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

/// A system verification after an event that asks for one. A failure leaves
/// the connection as the event left it: a proof older than a day refuses work.
async fn reverify(assets: &Assets, connection_id: &str, correlation: &str) {
    let Ok(Ok(facts)) = assets.store.connection_by_system(connection_id).await else {
        return;
    };
    if let Ok(seen) = look(
        assets,
        facts.installation_id,
        Some(facts.account_id),
        None,
        "verify",
    )
    .await
    {
        let _ = assets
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
    }
}

pub fn routes(assets: Assets) -> Router {
    Router::new()
        .route(&format!("{PREFIX}/overview"), get(overview))
        .route(&format!("{PREFIX}/activity"), get(activity))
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
    use super::{ProviderEvent, event_of, query_of, query_token, query_u64};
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
