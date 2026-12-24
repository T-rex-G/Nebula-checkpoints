//! The native GitHub App adapter (Genesis NX-4, ADR-112).
//!
//! It holds the app's credentials and speaks to GitHub for the control plane:
//! the app's own RS256 token, a user's code exchanged (with PKCE) only to ask
//! which installations that user reaches, an installation described by the
//! app, installation tokens minted for exactly the permissions and
//! repositories asked for, and the repository reads a scan needs. It decides
//! nothing: what an answer must say is `nv_authority::connection`'s.
//!
//! Custody. The app's key, the client and webhook secrets, and every token
//! stay inside this crate: no accessor returns one, `Debug` redacts them, and
//! they go nowhere but the `Authorization` header (or the token exchange body)
//! of a request to the configured GitHub. Nothing here logs.
//!
//! Transport. HTTPS through rustls with the platform's roots; plain HTTP only
//! to a loopback address, and only when the deployment says so (the local
//! simulator). No redirect is followed, every request has a deadline, and
//! every body is read under a bound.

pub mod codec;

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use http_body_util::{BodyExt, Full, Limited};
use hyper::body::Bytes;
use hyper::header::{ACCEPT, AUTHORIZATION, CONTENT_TYPE, HeaderMap, USER_AGENT};
use hyper::{Method, Request, StatusCode};
use hyper_rustls::HttpsConnector;
use hyper_util::client::legacy::Client;
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::rt::TokioExecutor;
use serde_json::Value;

use codec::field;

pub use codec::AppKey;

/// The REST API version every request names.
pub const API_VERSION: &str = "2026-03-10";
const AGENT: &str = "Nebulavisory";
/// The most a JSON answer may be, except a tree's.
const ANSWER_LIMIT: usize = 4 * 1024 * 1024;
/// The most a recursive tree's answer may be.
const TREE_LIMIT: usize = 32 * 1024 * 1024;
/// Pages read of any list, at a hundred a page.
const USER_PAGES: u32 = 10;
const REPOSITORY_PAGES: u32 = 30;

/// Why the adapter has no answer. Each is a refusal to the caller.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GithubError {
    /// The configuration, or an argument, is not something this adapter sends.
    Configuration,
    Unauthorized,
    Forbidden,
    NotFound,
    /// The provider refused the request as made (a used code, an unknown repository id).
    Rejected,
    RateLimited,
    Timeout,
    /// The provider could not be reached, answered with a server error, or redirected.
    Unavailable,
    TooLarge,
    /// The answer is not what the API documents.
    Malformed,
}

impl GithubError {
    /// The code the control plane and the audit record.
    #[must_use]
    pub const fn code(self) -> &'static str {
        match self {
            Self::Configuration => "provider_configuration",
            Self::Unauthorized => "provider_unauthorized",
            Self::Forbidden => "provider_forbidden",
            Self::NotFound => "provider_not_found",
            Self::Rejected => "provider_rejected",
            Self::RateLimited => "provider_rate_limited",
            Self::Timeout => "provider_timeout",
            Self::Unavailable => "provider_unavailable",
            Self::TooLarge => "provider_too_large",
            Self::Malformed => "provider_malformed",
        }
    }
}

/// A value that must not be shown: `Debug` redacts it and nothing returns it.
#[derive(Clone)]
struct Secret(String);

impl std::fmt::Debug for Secret {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("[redacted]")
    }
}

/// Where requests go: an origin and an optional path prefix (GitHub Enterprise
/// Server's `/api/v3`), never credentials, a query or a fragment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Base(String);

impl Base {
    /// `https://…`, or `http://` to a loopback host when `loopback_http`.
    #[must_use]
    pub fn parse(text: &str, loopback_http: bool) -> Option<Self> {
        let trimmed = text.trim_end_matches('/');
        let rest = if let Some(rest) = trimmed.strip_prefix("https://") {
            rest
        } else {
            let rest = trimmed.strip_prefix("http://").filter(|_| loopback_http)?;
            let host = rest.split('/').next()?;
            let name = host.rsplit_once(':').map_or(host, |(name, port)| {
                if port.bytes().all(|b| b.is_ascii_digit()) {
                    name
                } else {
                    host
                }
            });
            if !matches!(name, "127.0.0.1" | "localhost" | "[::1]") {
                return None;
            }
            rest
        };
        let clean = !rest.is_empty()
            && rest.bytes().all(|b| {
                b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b':' | b'/' | b'[' | b']')
            })
            && !rest.starts_with('/');
        clean.then(|| Self(trimmed.to_owned()))
    }

    fn url(&self, path: &str) -> String {
        format!("{}{path}", self.0)
    }

    fn is_http(&self) -> bool {
        self.0.starts_with("http://")
    }
}

/// What the deployment configured for its GitHub App.
#[derive(Debug)]
pub struct AppConfig {
    pub app_id: u64,
    pub app_slug: String,
    pub client_id: String,
    client_secret: Secret,
    key: AppKey,
    webhook_secret: Secret,
    pub api: Base,
    pub web: Base,
}

fn token_like(value: &str, max: usize) -> bool {
    (1..=max).contains(&value.len())
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

impl AppConfig {
    /// The configuration, or `None` when a part is malformed: the slug and
    /// client id as GitHub spells them, secrets of a usable length, a key ring
    /// accepts.
    #[must_use]
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        app_id: u64,
        app_slug: &str,
        client_id: &str,
        client_secret: &str,
        key_pem: &str,
        webhook_secret: &str,
        api: Base,
        web: Base,
    ) -> Option<Self> {
        let slug = !app_slug.is_empty()
            && app_slug.len() <= 100
            && app_slug
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-');
        let secrets = client_secret.len() >= 16 && webhook_secret.len() >= 16;
        if app_id == 0 || !slug || !token_like(client_id, 64) || !secrets {
            return None;
        }
        Some(Self {
            app_id,
            app_slug: app_slug.to_owned(),
            client_id: client_id.to_owned(),
            client_secret: Secret(client_secret.to_owned()),
            key: AppKey::from_pem(key_pem)?,
            webhook_secret: Secret(webhook_secret.to_owned()),
            api,
            web,
        })
    }

    /// Where the browser goes to install the app, carrying the flow's state.
    #[must_use]
    pub fn install_url(&self, state: &str) -> String {
        let query = form_urlencoded::Serializer::new(String::new())
            .append_pair("state", state)
            .finish();
        self.web.url(&format!(
            "/apps/{}/installations/new?{query}",
            self.app_slug
        ))
    }

    /// Where the browser goes to authorise the app as the installing user (PKCE S256).
    #[must_use]
    pub fn authorize_url(&self, state: &str, challenge: &str, redirect_uri: &str) -> String {
        let query = form_urlencoded::Serializer::new(String::new())
            .append_pair("client_id", &self.client_id)
            .append_pair("redirect_uri", redirect_uri)
            .append_pair("state", state)
            .append_pair("code_challenge", challenge)
            .append_pair("code_challenge_method", "S256")
            .append_pair("allow_signup", "false")
            .finish();
        self.web.url(&format!("/login/oauth/authorize?{query}"))
    }

    /// Whether a delivery's raw body carries this app's webhook signature.
    #[must_use]
    pub fn webhook_holds(&self, body: &[u8], signature: &str) -> bool {
        codec::webhook_signature_holds(self.webhook_secret.0.as_bytes(), body, signature)
    }
}

/// A user's token, held only while the flow asks which installations the user reaches.
#[derive(Debug)]
pub struct UserToken(Secret);

/// What an installation token reaches, as the provider said when it minted it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TokenScope {
    pub permissions: BTreeMap<String, String>,
    pub repositories: Option<Vec<u64>>,
    pub expires_at_micros: i64,
}

/// An installation token: only the adapter can use it.
#[derive(Debug, Clone)]
pub struct InstallationToken {
    token: Secret,
    pub installation_id: u64,
    pub scope: TokenScope,
}

/// An installation as GitHub describes it to the app.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InstallationFacts {
    pub installation_id: u64,
    pub app_id: u64,
    pub account_id: u64,
    pub account_login: String,
    /// `User` or `Organization`, as GitHub says it.
    pub account_kind: String,
    /// `selected` or `all`.
    pub repository_selection: String,
    pub permissions: BTreeMap<String, String>,
    pub suspended: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Repository {
    pub id: u64,
    pub full_name: String,
    pub default_branch: String,
    pub private: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TreeEntry {
    pub path: String,
    pub mode: String,
    /// `blob`, `tree` or `commit` (a submodule).
    pub kind: String,
    pub sha: String,
    pub size: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Tree {
    pub entries: Vec<TreeEntry>,
    pub truncated: bool,
}

fn now_seconds() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |since| {
            i64::try_from(since.as_secs()).unwrap_or(i64::MAX)
        })
}

fn is_sha(text: &str) -> bool {
    text.len() == 40
        && text
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn is_full_name(text: &str) -> bool {
    let Some((owner, name)) = text.split_once('/') else {
        return false;
    };
    (1..=99).contains(&owner.len())
        && owner
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        && (1..=100).contains(&name.len())
        && name != "."
        && name != ".."
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

fn is_reference(text: &str) -> bool {
    (1..=255).contains(&text.len())
        && !text.contains("..")
        && !text.starts_with('/')
        && text
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b'/'))
}

fn text_of(value: &Value, key: &str, max: usize) -> Result<String, GithubError> {
    value[key]
        .as_str()
        .filter(|text| !text.is_empty() && text.len() <= max)
        .map(str::to_owned)
        .ok_or(GithubError::Malformed)
}

fn id_of(value: &Value, key: &str) -> Result<u64, GithubError> {
    value[key]
        .as_u64()
        .filter(|id| *id > 0)
        .ok_or(GithubError::Malformed)
}

fn permissions_of(value: &Value) -> Result<BTreeMap<String, String>, GithubError> {
    let object = value.as_object().ok_or(GithubError::Malformed)?;
    object
        .iter()
        .map(|(name, level)| {
            level
                .as_str()
                .map(|level| (name.clone(), level.to_owned()))
                .ok_or(GithubError::Malformed)
        })
        .collect()
}

fn repository_of(value: &Value) -> Result<Repository, GithubError> {
    let full_name = text_of(value, "full_name", 200)?;
    if !is_full_name(&full_name) {
        return Err(GithubError::Malformed);
    }
    Ok(Repository {
        id: id_of(value, "id")?,
        full_name,
        default_branch: text_of(value, "default_branch", 255)?,
        private: field(value, "private")
            .as_bool()
            .ok_or(GithubError::Malformed)?,
    })
}

/// An answer's document, or the error its status is.
fn answered(status: StatusCode, headers: &HeaderMap, body: &[u8]) -> Result<Value, GithubError> {
    if !status.is_success() {
        let exhausted = headers
            .get("x-ratelimit-remaining")
            .is_some_and(|value| value.as_bytes() == b"0")
            || headers.contains_key("retry-after");
        return Err(match status.as_u16() {
            401 => GithubError::Unauthorized,
            403 | 429 if exhausted || status.as_u16() == 429 => GithubError::RateLimited,
            403 => GithubError::Forbidden,
            404 => GithubError::NotFound,
            409 | 422 => GithubError::Rejected,
            _ => GithubError::Unavailable,
        });
    }
    serde_json::from_slice(body).map_err(|_| GithubError::Malformed)
}

type Https = Client<HttpsConnector<HttpConnector>, Full<Bytes>>;

/// The adapter: the app's configuration and one HTTP client.
#[derive(Debug, Clone)]
pub struct Github {
    config: Arc<AppConfig>,
    client: Https,
    deadline: Duration,
}

struct Call<'a> {
    method: Method,
    url: String,
    authorization: Option<String>,
    accept: &'a str,
    body: Option<Vec<u8>>,
    limit: usize,
}

impl Github {
    /// An adapter over `config`, each request bounded by `deadline`.
    ///
    /// # Errors
    ///
    /// [`GithubError::Configuration`] when the platform's roots cannot be read.
    pub fn new(config: AppConfig, deadline: Duration) -> Result<Self, GithubError> {
        // shortcut: ring has no post-quantum key exchange (rustls marks it deprecated
        // for that); aws-lc-rs would need its C build in every image. Revisit at cutover.
        #[allow(deprecated)]
        let provider = rustls::crypto::ring::default_provider();
        let builder = hyper_rustls::HttpsConnectorBuilder::new()
            .with_provider_and_native_roots(provider)
            .map_err(|_| GithubError::Configuration)?;
        let loopback = config.api.is_http() || config.web.is_http();
        let connector = if loopback {
            builder.https_or_http().enable_http1().build()
        } else {
            builder.https_only().enable_http1().build()
        };
        Ok(Self {
            config: Arc::new(config),
            client: Client::builder(TokioExecutor::new()).build(connector),
            deadline,
        })
    }

    #[must_use]
    pub fn config(&self) -> &AppConfig {
        &self.config
    }

    async fn send(&self, call: Call<'_>) -> Result<(StatusCode, HeaderMap, Bytes), GithubError> {
        let mut request = Request::builder()
            .method(call.method)
            .uri(&call.url)
            .header(ACCEPT, call.accept)
            .header(USER_AGENT, AGENT)
            .header("X-GitHub-Api-Version", API_VERSION);
        if let Some(authorization) = call.authorization {
            request = request.header(AUTHORIZATION, authorization);
        }
        let body = match call.body {
            Some(body) => {
                request = request.header(CONTENT_TYPE, "application/json");
                Full::new(Bytes::from(body))
            }
            None => Full::new(Bytes::new()),
        };
        let request = request.body(body).map_err(|_| GithubError::Configuration)?;
        let exchange = async {
            let response = self
                .client
                .request(request)
                .await
                .map_err(|_| GithubError::Unavailable)?;
            let (parts, body) = response.into_parts();
            let bytes = Limited::new(body, call.limit)
                .collect()
                .await
                .map_err(|error| {
                    if error
                        .downcast_ref::<http_body_util::LengthLimitError>()
                        .is_some()
                    {
                        GithubError::TooLarge
                    } else {
                        GithubError::Unavailable
                    }
                })?
                .to_bytes();
            Ok((parts.status, parts.headers, bytes))
        };
        tokio::time::timeout(self.deadline, exchange)
            .await
            .unwrap_or(Err(GithubError::Timeout))
    }

    async fn json(&self, call: Call<'_>) -> Result<Value, GithubError> {
        let (status, headers, body) = self.send(call).await?;
        answered(status, &headers, &body)
    }

    fn app_authorization(&self) -> Result<String, GithubError> {
        self.config
            .key
            .app_token(&self.config.app_id.to_string(), now_seconds())
            .map(|token| format!("Bearer {token}"))
            .ok_or(GithubError::Configuration)
    }

    fn api_call(&self, method: Method, path: &str, authorization: String) -> Call<'static> {
        Call {
            method,
            url: self.config.api.url(path),
            authorization: Some(authorization),
            accept: "application/vnd.github+json",
            body: None,
            limit: ANSWER_LIMIT,
        }
    }

    /// The user's token for a code GitHub sent to the callback, proven by the
    /// flow's PKCE verifier.
    ///
    /// # Errors
    ///
    /// [`GithubError::Rejected`] for a code GitHub does not take; any other
    /// error when it could not be asked.
    pub async fn exchange_code(
        &self,
        code: &str,
        verifier: &str,
        redirect_uri: &str,
    ) -> Result<UserToken, GithubError> {
        if !token_like(code, 512) || !token_like(verifier, 128) {
            return Err(GithubError::Rejected);
        }
        let body = serde_json::json!({
            "client_id": self.config.client_id,
            "client_secret": self.config.client_secret.0,
            "code": code,
            "redirect_uri": redirect_uri,
            "code_verifier": verifier,
        });
        let answer = self
            .json(Call {
                method: Method::POST,
                url: self.config.web.url("/login/oauth/access_token"),
                authorization: None,
                accept: "application/json",
                body: Some(body.to_string().into_bytes()),
                limit: ANSWER_LIMIT,
            })
            .await?;
        if answer.get("error").is_some() {
            return Err(GithubError::Rejected);
        }
        let token = text_of(&answer, "access_token", 4096)?;
        Ok(UserToken(Secret(token)))
    }

    /// The provider user the token is.
    ///
    /// # Errors
    ///
    /// Any [`GithubError`] the provider's answer is.
    pub async fn user_id(&self, user: &UserToken) -> Result<u64, GithubError> {
        let answer = self
            .json(self.api_call(Method::GET, "/user", format!("Bearer {}", user.0.0)))
            .await?;
        id_of(&answer, "id")
    }

    /// Whether the user's token reaches the app's installation `installation_id`,
    /// as GitHub lists the installations the user may access.
    ///
    /// # Errors
    ///
    /// Any [`GithubError`] a page's answer is.
    pub async fn user_reaches(
        &self,
        user: &UserToken,
        installation_id: u64,
    ) -> Result<bool, GithubError> {
        for page in 1..=USER_PAGES {
            let answer = self
                .json(self.api_call(
                    Method::GET,
                    &format!("/user/installations?per_page=100&page={page}"),
                    format!("Bearer {}", user.0.0),
                ))
                .await?;
            let listed = field(&answer, "installations")
                .as_array()
                .ok_or(GithubError::Malformed)?;
            if listed.iter().any(|item| {
                field(item, "id").as_u64() == Some(installation_id)
                    && field(item, "app_id").as_u64() == Some(self.config.app_id)
            }) {
                return Ok(true);
            }
            if listed.len() < 100 {
                break;
            }
        }
        Ok(false)
    }

    /// The installation, as GitHub describes it to the app.
    ///
    /// # Errors
    ///
    /// Any [`GithubError`] the provider's answer is.
    pub async fn installation(
        &self,
        installation_id: u64,
    ) -> Result<InstallationFacts, GithubError> {
        let answer = self
            .json(self.api_call(
                Method::GET,
                &format!("/app/installations/{installation_id}"),
                self.app_authorization()?,
            ))
            .await?;
        let account = &field(&answer, "account");
        Ok(InstallationFacts {
            installation_id: id_of(&answer, "id")?,
            app_id: id_of(&answer, "app_id")?,
            account_id: id_of(account, "id")?,
            account_login: text_of(account, "login", 100)?,
            account_kind: text_of(account, "type", 32)?,
            repository_selection: text_of(&answer, "repository_selection", 16)?,
            permissions: permissions_of(field(&answer, "permissions"))?,
            suspended: !field(&answer, "suspended_at").is_null(),
        })
    }

    /// A token for the installation with exactly `permissions`, and only
    /// `repositories` when named. The scope is the provider's own account of
    /// it; the caller holds it to what it asked for.
    ///
    /// # Errors
    ///
    /// Any [`GithubError`] the provider's answer is.
    pub async fn installation_token(
        &self,
        installation_id: u64,
        permissions: &[(&str, &str)],
        repositories: Option<&[u64]>,
    ) -> Result<InstallationToken, GithubError> {
        let mut body = serde_json::json!({
            "permissions": permissions.iter().map(|(name, level)| ((*name).to_owned(), Value::from(*level))).collect::<serde_json::Map<_, _>>(),
        });
        if let Some(ids) = repositories {
            if ids.is_empty() || ids.len() > 500 {
                return Err(GithubError::Configuration);
            }
            if let Some(fields) = body.as_object_mut() {
                fields.insert("repository_ids".to_owned(), Value::from(ids.to_vec()));
            }
        }
        let mut call = self.api_call(
            Method::POST,
            &format!("/app/installations/{installation_id}/access_tokens"),
            self.app_authorization()?,
        );
        call.body = Some(body.to_string().into_bytes());
        let answer = self.json(call).await?;
        let token = text_of(&answer, "token", 4096)?;
        let expires_at_micros = field(&answer, "expires_at")
            .as_str()
            .and_then(codec::rfc3339_micros)
            .ok_or(GithubError::Malformed)?;
        let repositories = match answer.get("repositories") {
            None | Some(Value::Null) => None,
            Some(listed) => Some(
                listed
                    .as_array()
                    .ok_or(GithubError::Malformed)?
                    .iter()
                    .map(|item| id_of(item, "id"))
                    .collect::<Result<Vec<_>, _>>()?,
            ),
        };
        Ok(InstallationToken {
            token: Secret(token),
            installation_id,
            scope: TokenScope {
                permissions: permissions_of(field(&answer, "permissions"))?,
                repositories,
                expires_at_micros,
            },
        })
    }

    fn installation_call(&self, token: &InstallationToken, path: &str) -> Call<'static> {
        self.api_call(Method::GET, path, format!("Bearer {}", token.token.0))
    }

    /// The repositories the token reaches.
    ///
    /// # Errors
    ///
    /// Any [`GithubError`] a page's answer is; [`GithubError::TooLarge`] past
    /// the bound on pages.
    pub async fn repositories(
        &self,
        token: &InstallationToken,
    ) -> Result<Vec<Repository>, GithubError> {
        let mut found = Vec::new();
        for page in 1..=REPOSITORY_PAGES {
            let answer = self
                .json(self.installation_call(
                    token,
                    &format!("/installation/repositories?per_page=100&page={page}"),
                ))
                .await?;
            let listed = field(&answer, "repositories")
                .as_array()
                .ok_or(GithubError::Malformed)?;
            for item in listed {
                found.push(repository_of(item)?);
            }
            if listed.len() < 100 {
                return Ok(found);
            }
        }
        Err(GithubError::TooLarge)
    }

    /// The repository `full_name` names now. A name GitHub redirects is no
    /// longer a repository's own ([`GithubError::NotFound`]): the caller asks
    /// for the names again, by id, and is sent nowhere.
    ///
    /// # Errors
    ///
    /// As [`Github::commit`].
    pub async fn repository(
        &self,
        token: &InstallationToken,
        full_name: &str,
    ) -> Result<Repository, GithubError> {
        if !is_full_name(full_name) {
            return Err(GithubError::Configuration);
        }
        let (status, headers, body) = self
            .send(self.installation_call(token, &format!("/repos/{full_name}")))
            .await?;
        if status.is_redirection() {
            return Err(GithubError::NotFound);
        }
        repository_of(&answered(status, &headers, &body)?)
    }

    /// The commit a reference names in `full_name`.
    ///
    /// # Errors
    ///
    /// [`GithubError::Configuration`] for a name or reference this adapter does
    /// not send; any other [`GithubError`] the provider's answer is.
    pub async fn commit(
        &self,
        token: &InstallationToken,
        full_name: &str,
        reference: &str,
    ) -> Result<String, GithubError> {
        if !is_full_name(full_name) || !is_reference(reference) {
            return Err(GithubError::Configuration);
        }
        let answer = self
            .json(self.installation_call(token, &format!("/repos/{full_name}/commits/{reference}")))
            .await?;
        let sha = text_of(&answer, "sha", 40)?;
        if is_sha(&sha) {
            Ok(sha)
        } else {
            Err(GithubError::Malformed)
        }
    }

    /// The whole tree of commit `sha`, as GitHub lists it (it may say the list
    /// was cut short).
    ///
    /// # Errors
    ///
    /// As [`Github::commit`].
    pub async fn tree(
        &self,
        token: &InstallationToken,
        full_name: &str,
        sha: &str,
    ) -> Result<Tree, GithubError> {
        if !is_full_name(full_name) || !is_sha(sha) {
            return Err(GithubError::Configuration);
        }
        let mut call = self.installation_call(
            token,
            &format!("/repos/{full_name}/git/trees/{sha}?recursive=1"),
        );
        call.limit = TREE_LIMIT;
        let answer = self.json(call).await?;
        let entries = field(&answer, "tree")
            .as_array()
            .ok_or(GithubError::Malformed)?
            .iter()
            .map(|item| {
                Ok(TreeEntry {
                    path: text_of(item, "path", 4096)?,
                    mode: text_of(item, "mode", 8)?,
                    kind: text_of(item, "type", 8)?,
                    sha: text_of(item, "sha", 40)?,
                    size: field(item, "size").as_u64(),
                })
            })
            .collect::<Result<Vec<_>, GithubError>>()?;
        Ok(Tree {
            entries,
            truncated: field(&answer, "truncated").as_bool().unwrap_or(true),
        })
    }

    /// A blob's bytes, at most `max_bytes` of them, and only bytes whose git
    /// object id is `sha`: the blob asked for, not whatever was answered.
    ///
    /// # Errors
    ///
    /// [`GithubError::TooLarge`] past the bound; [`GithubError::Malformed`]
    /// for bytes that are not the blob `sha` names; otherwise as [`Github::commit`].
    pub async fn blob(
        &self,
        token: &InstallationToken,
        full_name: &str,
        sha: &str,
        max_bytes: usize,
    ) -> Result<Vec<u8>, GithubError> {
        use base64::Engine;
        if !is_full_name(full_name) || !is_sha(sha) {
            return Err(GithubError::Configuration);
        }
        let mut call =
            self.installation_call(token, &format!("/repos/{full_name}/git/blobs/{sha}"));
        call.limit = max_bytes.saturating_mul(2).saturating_add(64 * 1024);
        let answer = self.json(call).await?;
        if field(&answer, "encoding").as_str() != Some("base64") {
            return Err(GithubError::Malformed);
        }
        let encoded: String = field(&answer, "content")
            .as_str()
            .ok_or(GithubError::Malformed)?
            .chars()
            .filter(|c| !c.is_ascii_whitespace())
            .collect();
        let bytes = base64::engine::general_purpose::STANDARD
            .decode(encoded)
            .map_err(|_| GithubError::Malformed)?;
        if bytes.len() > max_bytes {
            return Err(GithubError::TooLarge);
        }
        // The bytes are the blob asked for, by git's own id of them, or nothing.
        if codec::git_blob_id(&bytes) != sha {
            return Err(GithubError::Malformed);
        }
        Ok(bytes)
    }
}

#[cfg(test)]
mod tests {
    use super::{Base, is_full_name, is_reference};

    #[test]
    fn only_https_or_an_allowed_loopback_is_a_base() {
        assert!(Base::parse("https://api.github.com", false).is_some());
        assert!(Base::parse("https://ghe.example.test/api/v3/", false).is_some());
        assert!(Base::parse("http://127.0.0.1:8123", true).is_some());
        assert!(Base::parse("http://localhost:8123", true).is_some());
        for refused in [
            ("http://127.0.0.1:8123", false),
            ("http://api.github.com", true),
            ("http://127.0.0.1.example.test", true),
            ("https://user:pass@api.github.com", false),
            ("https://api.github.com?x=1", false),
            ("https://api.github.com#x", false),
            ("ftp://api.github.com", false),
            ("https://", false),
        ] {
            assert!(Base::parse(refused.0, refused.1).is_none(), "{refused:?}");
        }
    }

    #[test]
    fn only_plain_names_and_references_reach_a_path() {
        assert!(is_full_name("octo-owner/repo.name_1"));
        for bad in ["octo", "a/b/c", "../x", "a/..", "a/b?c", "a b/c", "/a"] {
            assert!(!is_full_name(bad), "{bad}");
        }
        assert!(is_reference("main") && is_reference("feature/x-1"));
        for bad in ["", "../main", "/main", "a..b", "main?x", "ma in"] {
            assert!(!is_reference(bad), "{bad}");
        }
    }
}
