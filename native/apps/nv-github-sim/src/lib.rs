//! A deterministic, loopback-only GitHub simulator for the native adapter's
//! local tests (Genesis NX-4/NX-5, ADR-112). A development tool: never
//! deployed, never talks to GitHub.
//!
//! It answers exactly the requests `nv_github` makes, with the JSON shapes it
//! parses: the install and authorize redirects, the PKCE code exchange, the
//! user's installations, the app's view of an installation, scoped
//! installation tokens, and the repository reads a scan needs. One listener
//! serves the API and the web endpoints both. Tokens are `simuser_…` and
//! `siminst_…`, never shaped like GitHub's, and no token value is logged.
//!
//! The `/_sim/*` admin routes (unauthenticated: the binary only binds
//! loopback) read the request log, inject faults and change the scenario.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::{self, Write as _};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use axum::body::Bytes;
use axum::extract::{Request, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::{Json, Router};
use base64::Engine as _;
use nv_github::codec;
use serde_json::{Map, Value, json};

const USER_PREFIX: &str = "simuser_";
const INSTALLATION_PREFIX: &str = "siminst_";
const CODE_LIFETIME: i64 = 600;
const USER_TOKEN_LIFETIME: i64 = 28_800;
const INSTALLATION_TOKEN_LIFETIME: i64 = 3_600;
const BODY_LIMIT: usize = 1024 * 1024;
/// When a suspended installation says it was suspended: fixed, so answers repeat.
const SUSPENDED_AT: &str = "2026-01-01T00:00:00Z";

/// One request the simulator answered (admin ones are not logged): its path
/// without the query, and which credential it carried, never the credential.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Logged {
    pub method: String,
    pub path: String,
    /// `none`, `app`, `user` or `installation`, by the bearer's shape.
    pub auth: &'static str,
}

/// What a fault does to the next requests under its path prefix.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Fault {
    /// Answer this status instead (403 and 429 also say the rate limit is spent).
    Status(u16),
    /// Wait this long, then answer as usual: past the client's deadline, a timeout.
    Delay(Duration),
}

/// The simulator: a cloneable handle on its one state.
#[derive(Clone)]
pub struct Sim(Arc<Mutex<World>>);

impl fmt::Debug for Sim {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        // The state holds live tokens: nothing of it is shown.
        formatter.write_str("Sim")
    }
}

struct Rule {
    prefix: String,
    status: Option<StatusCode>,
    delay: Duration,
    remaining: u32,
}

struct User {
    login: String,
    installations: Vec<u64>,
}

struct Installation {
    account: Value,
    repository_selection: String,
    permissions: Map<String, Value>,
    suspended: bool,
    repositories: Vec<u64>,
}

struct Repository {
    full_name: String,
    default_branch: String,
    private: bool,
    /// The default branch's commit, then those it was at: each is still read by its id.
    commits: Vec<Commit>,
    /// Names it had, which redirect.
    former: Vec<String>,
    /// A tag, left at the first commit it was at.
    tag: Option<String>,
}

struct Commit {
    id: String,
    tree: Vec<Value>,
    blobs: BTreeMap<String, Vec<u8>>,
}

struct Grant {
    challenge: String,
    redirect_uri: String,
    user: u64,
    expires: i64,
}

struct Minted {
    installation: u64,
    /// `None`: every repository the installation has when the token is used.
    repositories: Option<Vec<u64>>,
    expires: i64,
}

struct World {
    app_id: u64,
    app_slug: String,
    client_id: String,
    client_secret: String,
    setup_url: String,
    install_user: u64,
    install_installation: u64,
    token_overreach: bool,
    /// Whether the install and authorize pages wait for a click, as GitHub's
    /// do, instead of redirecting at once: the browser then arrives at the
    /// setup and callback addresses from this site, as it does from GitHub's.
    confirm_pages: bool,
    public_der: Vec<u8>,
    users: BTreeMap<u64, User>,
    /// Each with the JSON it was read from, which admin patches merge into.
    installations: BTreeMap<u64, (Value, Installation)>,
    repositories: BTreeMap<u64, (Value, Repository)>,
    codes: BTreeMap<String, Grant>,
    user_tokens: BTreeMap<String, (u64, i64)>,
    installation_tokens: BTreeMap<String, Minted>,
    faults: Vec<Rule>,
    log: Vec<Logged>,
}

type Query = BTreeMap<String, String>;

struct Call {
    method: String,
    path: String,
    query: Query,
    bearer: Option<String>,
    body: Bytes,
}

/// A refusal with GitHub's `{"message": …}` body.
#[derive(Debug, Clone, Copy)]
struct Refusal(StatusCode, &'static str);

const NOT_FOUND: Refusal = Refusal(StatusCode::NOT_FOUND, "Not Found");
const MOVED: Refusal = Refusal(StatusCode::MOVED_PERMANENTLY, "Moved Permanently");
const BAD_CREDENTIALS: Refusal = Refusal(StatusCode::UNAUTHORIZED, "Bad credentials");
const BAD_APP_TOKEN: Refusal = Refusal(
    StatusCode::UNAUTHORIZED,
    "A JSON web token could not be decoded",
);
const SUSPENDED: Refusal = Refusal(
    StatusCode::FORBIDDEN,
    "This installation has been suspended",
);
const NO_RANDOM: Refusal = Refusal(StatusCode::SERVICE_UNAVAILABLE, "No random source");

fn refuse(refusal: Refusal) -> Response {
    (refusal.0, Json(json!({ "message": refusal.1 }))).into_response()
}

fn reply(value: Value) -> Response {
    Json(value).into_response()
}

fn redirect(location: &str) -> Response {
    (StatusCode::FOUND, [(header::LOCATION, location.to_owned())]).into_response()
}

/// A page that sends the browser on only when its one link is followed.
fn confirm(location: &str, action: &str) -> Response {
    let escaped = location
        .chars()
        .fold(String::with_capacity(location.len()), |mut kept, c| {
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
    (
        StatusCode::OK,
        [(header::CONTENT_TYPE, "text/html; charset=utf-8")],
        format!(
            "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\"><title>{action}</title></head><body><main><h1>{action}</h1><a href=\"{escaped}\">{action}</a></main></body></html>"
        ),
    )
        .into_response()
}

fn now_seconds() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |since| {
            i64::try_from(since.as_secs()).unwrap_or(i64::MAX)
        })
}

// ---- scenario reading -------------------------------------------------------

fn field<'a>(value: &'a Value, key: &str) -> Result<&'a Value, String> {
    value.get(key).ok_or_else(|| format!("`{key}` is missing"))
}

fn text(value: &Value, key: &str) -> Result<String, String> {
    field(value, key)?
        .as_str()
        .filter(|text| !text.is_empty())
        .map(str::to_owned)
        .ok_or_else(|| format!("`{key}` must be a non-empty string"))
}

fn optional_text<'a>(value: &'a Value, key: &str) -> Result<Option<&'a str>, String> {
    value
        .get(key)
        .map(|found| {
            found
                .as_str()
                .ok_or_else(|| format!("`{key}` must be a string"))
        })
        .transpose()
}

fn number(value: &Value, key: &str) -> Result<u64, String> {
    field(value, key)?
        .as_u64()
        .filter(|number| *number > 0)
        .ok_or_else(|| format!("`{key}` must be a positive integer"))
}

fn flag(value: &Value, key: &str) -> Result<bool, String> {
    field(value, key)?
        .as_bool()
        .ok_or_else(|| format!("`{key}` must be true or false"))
}

fn numbers(value: &Value, key: &str) -> Result<Vec<u64>, String> {
    field(value, key)?
        .as_array()
        .and_then(|items| {
            items
                .iter()
                .map(|item| item.as_u64().filter(|number| *number > 0))
                .collect()
        })
        .ok_or_else(|| format!("`{key}` must be a list of positive integers"))
}

fn take(scenario: &mut Value, key: &str) -> Result<Vec<Value>, String> {
    match scenario.get_mut(key).map(Value::take) {
        Some(Value::Array(items)) => Ok(items),
        _ => Err(format!("`{key}` must be a list")),
    }
}

/// The first 40 hex characters of SHA-256 over `parts` joined by NUL.
fn sha40(parts: &[&str]) -> String {
    let mut hex = codec::sha256_hex(parts.join("\0").as_bytes());
    hex.truncate(40);
    hex
}

fn installation(raw: &Value) -> Result<(u64, Installation), String> {
    let id = number(raw, "id")?;
    let read = || {
        let account = field(raw, "account")?;
        let account = json!({
            "id": number(account, "id")?,
            "login": text(account, "login")?,
            "type": text(account, "type")?,
        });
        let repository_selection = text(raw, "repository_selection")?;
        if !matches!(repository_selection.as_str(), "selected" | "all") {
            return Err("`repository_selection` must be selected or all".to_owned());
        }
        let permissions = field(raw, "permissions")?
            .as_object()
            .filter(|levels| levels.values().all(Value::is_string))
            .cloned()
            .ok_or("`permissions` must map names to levels")?;
        Ok(Installation {
            account,
            repository_selection,
            permissions,
            suspended: flag(raw, "suspended")?,
            repositories: numbers(raw, "repositories")?,
        })
    };
    read()
        .map(|installation| (id, installation))
        .map_err(|problem: String| format!("installation {id}: {problem}"))
}

/// A file's tree entry: mode, type, sha and, for a blob, its bytes.
type FileEntry = (String, &'static str, String, Option<Vec<u8>>);

/// The tree entry `file` (at `path`) makes.
fn file_entry(file: &Value, path: &str) -> Result<FileEntry, String> {
    let mode = optional_text(file, "mode")?;
    match (optional_text(file, "kind")?.unwrap_or("blob"), mode) {
        ("blob", mode) => {
            let mode = mode.unwrap_or("100644");
            if !matches!(mode, "100644" | "100755" | "120000") {
                return Err(format!(
                    "`{path}`: a blob's mode is 100644, 100755 or 120000"
                ));
            }
            let content = field(file, "content")?
                .as_str()
                .ok_or_else(|| format!("`{path}`: `content` must be a string"))?;
            // Git's own id of the bytes, as GitHub names a blob.
            Ok((
                mode.to_owned(),
                "blob",
                codec::git_blob_id(content.as_bytes()),
                Some(content.as_bytes().to_vec()),
            ))
        }
        ("commit", None | Some("160000")) => Ok((
            "160000".to_owned(),
            "commit",
            sha40(&["commit", path]),
            None,
        )),
        _ => Err(format!("`{path}`: kind is blob or commit (mode 160000)")),
    }
}

fn tree_entry(path: &str, mode: &str, kind: &str, sha: &str, size: Option<usize>) -> Value {
    let mut entry = json!({ "path": path, "mode": mode, "type": kind, "sha": sha });
    if let (Some(size), Some(fields)) = (size, entry.as_object_mut()) {
        fields.insert("size".to_owned(), Value::from(size));
    }
    entry
}

fn repository(raw: &Value) -> Result<(u64, Repository), String> {
    let id = number(raw, "id")?;
    let read = || {
        let full_name = text(raw, "full_name")?;
        let shaped = full_name.split_once('/').is_some_and(|(owner, name)| {
            !owner.is_empty() && !name.is_empty() && !name.contains('/')
        });
        if !shaped {
            return Err("`full_name` must be owner/name".to_owned());
        }
        let files = field(raw, "files")?
            .as_array()
            .ok_or("`files` must be a list")?;
        let mut entries = BTreeMap::new();
        let mut blobs = BTreeMap::new();
        for file in files {
            let path = text(file, "path")?;
            if !path
                .split('/')
                .all(|part| !part.is_empty() && part != "." && part != "..")
            {
                return Err(format!("`{path}` is not a plain relative path"));
            }
            let (mode, kind, sha, bytes) = file_entry(file, &path)?;
            let size = bytes.as_ref().map(Vec::len);
            // `answer`: other bytes than the blob's own, answered under its id
            // (a provider or a path between that answers wrongly).
            let answer = optional_text(file, "answer")?.map(|text| text.as_bytes().to_vec());
            if let Some(bytes) = answer.or(bytes) {
                blobs.insert(sha.clone(), bytes);
            }
            if entries
                .insert(path.clone(), (mode, kind, sha, size))
                .is_some()
            {
                return Err(format!("`{path}` is listed twice"));
            }
        }
        // The commit names the sorted (path, mode, kind, sha) list, so a change to any file moves it.
        let manifest: Vec<String> = entries
            .iter()
            .map(|(path, (mode, kind, sha, _))| format!("{path}\0{mode}\0{kind}\0{sha}"))
            .collect();
        let commit = sha40(&[&manifest.join("\n")]);
        let directories: BTreeSet<&str> = entries
            .keys()
            .flat_map(|path| {
                path.match_indices('/')
                    .filter_map(move |(at, _)| path.get(..at))
            })
            .collect();
        if let Some(both) = directories.iter().find(|dir| entries.contains_key(**dir)) {
            return Err(format!("`{both}` is both a file and a directory"));
        }
        let mut tree: BTreeMap<&str, Value> = entries
            .iter()
            .map(|(path, (mode, kind, sha, size))| {
                (path.as_str(), tree_entry(path, mode, kind, sha, *size))
            })
            .collect();
        for dir in &directories {
            tree.insert(
                dir,
                tree_entry(dir, "040000", "tree", &sha40(&["tree", dir]), None),
            );
        }
        Ok(Repository {
            default_branch: text(raw, "default_branch")?,
            private: flag(raw, "private")?,
            full_name,
            commits: vec![Commit {
                id: commit,
                tree: tree.into_values().collect(),
                blobs,
            }],
            former: Vec::new(),
            tag: optional_text(raw, "tag")?.map(str::to_owned),
        })
    };
    read()
        .map(|repository| (id, repository))
        .map_err(|problem: String| format!("repository {id}: {problem}"))
}

fn known(ids: &[u64], repositories: &BTreeMap<u64, (Value, Repository)>) -> Result<(), String> {
    match ids.iter().find(|id| !repositories.contains_key(id)) {
        Some(id) => Err(format!("repository {id} is not in the scenario")),
        None => Ok(()),
    }
}

/// RFC 7386 merge patch: objects merge key by key, `null` removes, anything else replaces.
fn merge(target: &mut Value, patch: &Value) {
    if let (Some(fields), Some(changes)) = (target.as_object_mut(), patch.as_object()) {
        for (key, change) in changes {
            if change.is_null() {
                fields.remove(key);
            } else {
                merge(fields.entry(key.clone()).or_insert(Value::Null), change);
            }
        }
        return;
    }
    *target = patch.clone();
}

// ---- requests -----------------------------------------------------------------

fn decode(text: &str) -> String {
    let mut out = Vec::with_capacity(text.len());
    let mut bytes = text.bytes();
    while let Some(byte) = bytes.next() {
        let escaped = (byte == b'%')
            .then(|| bytes.clone().take(2).collect::<Vec<u8>>())
            .filter(|pair| pair.len() == 2 && pair.iter().all(u8::is_ascii_hexdigit))
            .and_then(|pair| String::from_utf8(pair).ok())
            .and_then(|pair| u8::from_str_radix(&pair, 16).ok());
        match (escaped, byte) {
            (Some(decoded), _) => {
                out.push(decoded);
                bytes.nth(1);
            }
            (None, b'+') => out.push(b' '),
            (None, other) => out.push(other),
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn encode(text: &str) -> String {
    text.bytes().fold(String::new(), |mut out, byte| {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~') {
            out.push(char::from(byte));
        } else {
            let _ = write!(out, "%{byte:02X}");
        }
        out
    })
}

fn query_pairs(query: &str) -> Query {
    query
        .split('&')
        .filter(|pair| !pair.is_empty())
        .map(|pair| {
            let (key, value) = pair.split_once('=').unwrap_or((pair, ""));
            (decode(key), decode(value))
        })
        .collect()
}

fn bearer(headers: &HeaderMap) -> Option<String> {
    headers
        .get(header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.strip_prefix("Bearer "))
        .map(str::to_owned)
}

fn auth_kind(bearer: Option<&str>) -> &'static str {
    match bearer {
        Some(token) if token.starts_with(USER_PREFIX) => "user",
        Some(token) if token.starts_with(INSTALLATION_PREFIX) => "installation",
        Some(token) if token.split('.').count() == 3 => "app",
        _ => "none",
    }
}

fn separator(url: &str) -> char {
    if url.contains('?') { '&' } else { '?' }
}

fn page(items: Vec<Value>, query: &Query) -> Vec<Value> {
    let number = |key: &str, default: usize| {
        query
            .get(key)
            .and_then(|value| value.parse::<usize>().ok())
            .unwrap_or(default)
    };
    let per_page = number("per_page", 30).clamp(1, 100);
    let skip = number("page", 1).saturating_sub(1).saturating_mul(per_page);
    items.into_iter().skip(skip).take(per_page).collect()
}

fn fault(status: StatusCode) -> Response {
    let mut response = (status, Json(json!({ "message": "Simulated fault" }))).into_response();
    if matches!(status.as_u16(), 403 | 429) {
        response
            .headers_mut()
            .insert("x-ratelimit-remaining", HeaderValue::from_static("0"));
    }
    response
}

fn fault_rule(value: &Value) -> Result<Rule, String> {
    let status = match value.get("status") {
        None | Some(Value::Null) => None,
        Some(status) => Some(
            status
                .as_u64()
                .and_then(|status| u16::try_from(status).ok())
                .and_then(|status| StatusCode::from_u16(status).ok())
                .ok_or("`status` must be an HTTP status")?,
        ),
    };
    let count = match value.get("count") {
        None => 1,
        Some(count) => count
            .as_u64()
            .and_then(|count| u32::try_from(count).ok())
            .ok_or("`count` must be a small integer")?,
    };
    let delay = match value.get("delay_ms") {
        None => 0,
        Some(delay) => delay.as_u64().ok_or("`delay_ms` must be an integer")?,
    };
    Ok(Rule {
        prefix: text(value, "path_prefix")?,
        status,
        delay: Duration::from_millis(delay),
        remaining: count,
    })
}

/// The simulator's routes: one dispatcher, so an unknown path answers
/// GitHub's 404 and every request outside `/_sim/` is logged first.
pub fn router(sim: Sim) -> Router {
    Router::new().fallback(handle).with_state(sim)
}

async fn handle(State(sim): State<Sim>, request: Request) -> Response {
    let (parts, body) = request.into_parts();
    let Ok(body) = axum::body::to_bytes(body, BODY_LIMIT).await else {
        return refuse(Refusal(StatusCode::PAYLOAD_TOO_LARGE, "Body too large"));
    };
    let call = Call {
        method: parts.method.as_str().to_owned(),
        path: parts.uri.path().to_owned(),
        query: query_pairs(parts.uri.query().unwrap_or_default()),
        bearer: bearer(&parts.headers),
        body,
    };
    if let Some(rest) = call.path.strip_prefix("/_sim/") {
        return sim.world().admin(&call.method, rest, &call.body);
    }
    let fault_now = sim.world().arrive(&call);
    if let Some((delay, status)) = fault_now {
        tokio::time::sleep(delay).await;
        if let Some(status) = status {
            return fault(status);
        }
    }
    sim.world().answer(&call)
}

impl Sim {
    /// A simulator for `scenario` (the shape the crate's tests use), checking
    /// app tokens against the app's public key (`RSAPublicKey` DER).
    pub fn new(scenario: Value, app_public_key_der: Vec<u8>) -> Result<Self, String> {
        let mut scenario = scenario;
        let mut repositories = BTreeMap::new();
        for raw in take(&mut scenario, "repositories")? {
            let (id, parsed) = repository(&raw)?;
            if repositories.insert(id, (raw, parsed)).is_some() {
                return Err(format!("repository {id} is listed twice"));
            }
        }
        let mut installations = BTreeMap::new();
        for raw in take(&mut scenario, "installations")? {
            let (id, parsed) = installation(&raw)?;
            known(&parsed.repositories, &repositories)?;
            if installations.insert(id, (raw, parsed)).is_some() {
                return Err(format!("installation {id} is listed twice"));
            }
        }
        let mut users = BTreeMap::new();
        for raw in take(&mut scenario, "users")? {
            let user = User {
                login: text(&raw, "login")?,
                installations: numbers(&raw, "installations")?,
            };
            if users.insert(number(&raw, "id")?, user).is_some() {
                return Err("a user is listed twice".to_owned());
            }
        }
        let install_as = field(&scenario, "install_as")?;
        let (install_user, install_installation) = (
            number(install_as, "user")?,
            number(install_as, "installation")?,
        );
        if !users.contains_key(&install_user) || !installations.contains_key(&install_installation)
        {
            return Err("`install_as` must name a listed user and installation".to_owned());
        }
        let client_secret = text(&scenario, "client_secret")?;
        if client_secret.len() < 16 {
            return Err("`client_secret` must be at least 16 characters".to_owned());
        }
        Ok(Self(Arc::new(Mutex::new(World {
            app_id: number(&scenario, "app_id")?,
            app_slug: text(&scenario, "app_slug")?,
            client_id: text(&scenario, "client_id")?,
            client_secret,
            setup_url: text(&scenario, "setup_url")?,
            install_user,
            install_installation,
            token_overreach: flag(&scenario, "token_overreach")?,
            confirm_pages: scenario
                .get("confirm_pages")
                .map_or(Ok(false), |_| flag(&scenario, "confirm_pages"))?,
            public_der: app_public_key_der,
            users,
            installations,
            repositories,
            codes: BTreeMap::new(),
            user_tokens: BTreeMap::new(),
            installation_tokens: BTreeMap::new(),
            faults: Vec::new(),
            log: Vec::new(),
        }))))
    }

    fn world(&self) -> MutexGuard<'_, World> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Every request answered so far, oldest first.
    #[must_use]
    pub fn requests(&self) -> Vec<Logged> {
        self.world().log.clone()
    }

    /// The next `count` requests whose path starts with `path_prefix` meet `fault`.
    pub fn set_fault(&self, path_prefix: &str, fault: Fault, count: u32) {
        let (status, delay) = match fault {
            Fault::Status(status) => (StatusCode::from_u16(status).ok(), Duration::ZERO),
            Fault::Delay(delay) => (None, delay),
        };
        self.world().faults.push(Rule {
            prefix: path_prefix.to_owned(),
            status,
            delay,
            remaining: count,
        });
    }

    /// Merges `patch` (RFC 7386) into installation `id`; `"deleted": true` removes it.
    pub fn update_installation(&self, id: u64, patch: &Value) -> Result<(), String> {
        self.world().update_installation(id, patch)
    }

    /// Merges `patch` (RFC 7386) into repository `id` (a rename, new files).
    pub fn update_repository(&self, id: u64, patch: &Value) -> Result<(), String> {
        self.world().update_repository(id, patch)
    }
}

impl World {
    fn update_installation(&mut self, id: u64, patch: &Value) -> Result<(), String> {
        let (raw, _) = self
            .installations
            .get(&id)
            .ok_or_else(|| format!("installation {id} is not in the scenario"))?;
        if patch.get("deleted").and_then(Value::as_bool) == Some(true) {
            self.installations.remove(&id);
            return Ok(());
        }
        let mut merged = raw.clone();
        merge(&mut merged, patch);
        let (same, parsed) = installation(&merged)?;
        if same != id {
            return Err("an installation's id does not change".to_owned());
        }
        known(&parsed.repositories, &self.repositories)?;
        self.installations.insert(id, (merged, parsed));
        Ok(())
    }

    fn update_repository(&mut self, id: u64, patch: &Value) -> Result<(), String> {
        let (raw, _) = self
            .repositories
            .get(&id)
            .ok_or_else(|| format!("repository {id} is not in the scenario"))?;
        let mut merged = raw.clone();
        merge(&mut merged, patch);
        let (same, mut parsed) = repository(&merged)?;
        if same != id {
            return Err("a repository's id does not change".to_owned());
        }
        if let Some((_, before)) = self.repositories.remove(&id) {
            parsed.commits.extend(before.commits);
            parsed.former = before.former;
            parsed.former.push(before.full_name);
        }
        self.repositories.insert(id, (merged, parsed));
        Ok(())
    }

    fn admin(&mut self, method: &str, rest: &str, body: &[u8]) -> Response {
        let segments: Vec<&str> = rest.split('/').collect();
        let parsed = || {
            serde_json::from_slice::<Value>(body).map_err(|_| "the body must be JSON".to_owned())
        };
        let done = match (method, segments.as_slice()) {
            ("GET", ["requests"]) => {
                let log: Vec<Value> = self
                    .log
                    .iter()
                    .map(|entry| json!({ "method": entry.method, "path": entry.path, "auth": entry.auth }))
                    .collect();
                return Json(Value::from(log)).into_response();
            }
            ("POST", ["faults"]) => parsed()
                .and_then(|value| fault_rule(&value))
                .map(|rule| self.faults.push(rule)),
            ("POST", ["installations", id]) => match id.parse() {
                Ok(id) => parsed().and_then(|patch| self.update_installation(id, &patch)),
                Err(_) => return refuse(NOT_FOUND),
            },
            ("POST", ["repositories", id]) => match id.parse() {
                Ok(id) => parsed().and_then(|patch| self.update_repository(id, &patch)),
                Err(_) => return refuse(NOT_FOUND),
            },
            _ => return refuse(NOT_FOUND),
        };
        match done {
            Ok(()) => StatusCode::NO_CONTENT.into_response(),
            Err(problem) => (
                StatusCode::UNPROCESSABLE_ENTITY,
                Json(json!({ "message": problem })),
            )
                .into_response(),
        }
    }

    /// Logs the request and takes the first fault that matches it, if any.
    fn arrive(&mut self, call: &Call) -> Option<(Duration, Option<StatusCode>)> {
        self.log.push(Logged {
            method: call.method.clone(),
            path: call.path.clone(),
            auth: auth_kind(call.bearer.as_deref()),
        });
        let rule = self
            .faults
            .iter_mut()
            .find(|rule| rule.remaining > 0 && call.path.starts_with(&rule.prefix))?;
        rule.remaining = rule.remaining.saturating_sub(1);
        let taken = (rule.delay, rule.status);
        self.faults.retain(|rule| rule.remaining > 0);
        Some(taken)
    }

    fn answer(&mut self, call: &Call) -> Response {
        let segments: Vec<&str> = call.path.split('/').skip(1).collect();
        let bearer = call.bearer.as_deref();
        let answered = match (call.method.as_str(), segments.as_slice()) {
            ("GET", ["apps", slug, "installations", "new"]) => self.install(slug, &call.query),
            ("GET", ["login", "oauth", "authorize"]) => self.authorize(&call.query),
            ("POST", ["login", "oauth", "access_token"]) => self.access_token(&call.body),
            ("GET", ["user"]) => self.user(bearer),
            ("GET", ["user", "installations"]) => self.user_installations(bearer, &call.query),
            ("GET", ["app", "installations", id]) => self.app_installation(bearer, id),
            ("POST", ["app", "installations", id, "access_tokens"]) => {
                self.mint(bearer, id, &call.body)
            }
            ("GET", ["installation", "repositories"]) => {
                self.installation_repositories(bearer, &call.query)
            }
            ("GET", ["repos", owner, name]) => self.repository(bearer, owner, name),
            ("GET", ["repos", owner, name, "commits", reference @ ..]) if !reference.is_empty() => {
                self.commit(bearer, owner, name, &reference.join("/"))
            }
            ("GET", ["repos", owner, name, "git", "trees", sha]) => self.tree(
                bearer,
                owner,
                name,
                sha,
                call.query.contains_key("recursive"),
            ),
            ("GET", ["repos", owner, name, "git", "blobs", sha]) => {
                self.blob(bearer, owner, name, sha)
            }
            _ => Err(NOT_FOUND),
        };
        answered.unwrap_or_else(refuse)
    }

    fn install(&self, slug: &str, query: &Query) -> Result<Response, Refusal> {
        if slug != self.app_slug {
            return Err(NOT_FOUND);
        }
        let mut location = format!(
            "{}{}installation_id={}&setup_action=install",
            self.setup_url,
            separator(&self.setup_url),
            self.install_installation
        );
        if let Some(state) = query.get("state") {
            let _ = write!(location, "&state={}", encode(state));
        }
        Ok(if self.confirm_pages {
            confirm(&location, "Install")
        } else {
            redirect(&location)
        })
    }

    fn authorize(&mut self, query: &Query) -> Result<Response, Refusal> {
        let given = |key: &str| query.get(key).filter(|value| !value.is_empty());
        if given("client_id") != Some(&self.client_id) {
            return Err(NOT_FOUND);
        }
        let (Some(redirect_uri), Some(challenge), Some("S256")) = (
            given("redirect_uri"),
            given("code_challenge"),
            given("code_challenge_method").map(String::as_str),
        ) else {
            return Err(Refusal(
                StatusCode::BAD_REQUEST,
                "redirect_uri and an S256 code_challenge are required",
            ));
        };
        let code = codec::random_value(24).ok_or(NO_RANDOM)?;
        let mut location = format!("{redirect_uri}{}code={code}", separator(redirect_uri));
        if let Some(state) = given("state") {
            let _ = write!(location, "&state={}", encode(state));
        }
        let now = now_seconds();
        self.codes.retain(|_, grant| grant.expires > now);
        self.codes.insert(
            code,
            Grant {
                challenge: challenge.clone(),
                redirect_uri: redirect_uri.clone(),
                user: self.install_user,
                expires: now.saturating_add(CODE_LIFETIME),
            },
        );
        Ok(if self.confirm_pages {
            confirm(&location, "Authorize")
        } else {
            redirect(&location)
        })
    }

    fn access_token(&mut self, body: &[u8]) -> Result<Response, Refusal> {
        let asked: Value = serde_json::from_slice(body).unwrap_or(Value::Null);
        let given = |key: &str| asked.get(key).and_then(Value::as_str);
        let now = now_seconds();
        // The code is spent on its first use, whether or not the rest holds.
        let grant = given("code")
            .and_then(|code| self.codes.remove(code))
            .filter(|grant| {
                grant.expires > now
                    && given("client_id") == Some(self.client_id.as_str())
                    && given("client_secret") == Some(self.client_secret.as_str())
                    && given("redirect_uri") == Some(grant.redirect_uri.as_str())
                    && given("code_verifier")
                        .is_some_and(|verifier| codec::pkce_challenge(verifier) == grant.challenge)
            });
        let Some(grant) = grant else {
            return Ok(reply(json!({
                "error": "bad_verification_code",
                "error_description": "The code passed is incorrect or expired.",
            })));
        };
        let token = format!("{USER_PREFIX}{}", codec::random_value(24).ok_or(NO_RANDOM)?);
        self.user_tokens.insert(
            token.clone(),
            (grant.user, now.saturating_add(USER_TOKEN_LIFETIME)),
        );
        Ok(reply(json!({
            "access_token": token,
            "token_type": "bearer",
            "expires_in": USER_TOKEN_LIFETIME,
            "scope": "",
        })))
    }

    fn user_of(&self, bearer: Option<&str>) -> Result<(u64, &User), Refusal> {
        let (id, expires) = bearer
            .and_then(|token| self.user_tokens.get(token))
            .copied()
            .ok_or(BAD_CREDENTIALS)?;
        if expires <= now_seconds() {
            return Err(BAD_CREDENTIALS);
        }
        self.users
            .get(&id)
            .map(|user| (id, user))
            .ok_or(BAD_CREDENTIALS)
    }

    fn user(&self, bearer: Option<&str>) -> Result<Response, Refusal> {
        let (id, user) = self.user_of(bearer)?;
        Ok(reply(json!({ "id": id, "login": user.login })))
    }

    fn user_installations(&self, bearer: Option<&str>, query: &Query) -> Result<Response, Refusal> {
        let (_, user) = self.user_of(bearer)?;
        let listed: Vec<Value> = user
            .installations
            .iter()
            .filter_map(|id| {
                self.installations.get(id).map(|(_, installation)| {
                    json!({
                        "id": id,
                        "app_id": self.app_id,
                        "account": installation.account,
                        "repository_selection": installation.repository_selection,
                        "permissions": installation.permissions,
                    })
                })
            })
            .collect();
        Ok(reply(
            json!({ "total_count": listed.len(), "installations": page(listed, query) }),
        ))
    }

    fn app_authorized(&self, bearer: Option<&str>) -> Result<(), Refusal> {
        let issuer = self.app_id.to_string();
        if bearer.is_some_and(|token| {
            codec::app_token_holds(token, &self.public_der, &issuer, now_seconds())
        }) {
            Ok(())
        } else {
            Err(BAD_APP_TOKEN)
        }
    }

    fn installation_named(&self, id: &str) -> Result<(u64, &Installation), Refusal> {
        let id: u64 = id.parse().map_err(|_| NOT_FOUND)?;
        self.installations
            .get(&id)
            .map(|(_, installation)| (id, installation))
            .ok_or(NOT_FOUND)
    }

    fn app_installation(&self, bearer: Option<&str>, id: &str) -> Result<Response, Refusal> {
        self.app_authorized(bearer)?;
        let (id, installation) = self.installation_named(id)?;
        Ok(reply(json!({
            "id": id,
            "app_id": self.app_id,
            "account": installation.account,
            "repository_selection": installation.repository_selection,
            "permissions": installation.permissions,
            "events": [],
            "suspended_at": installation.suspended.then_some(SUSPENDED_AT),
        })))
    }

    fn repository_json(&self, id: u64) -> Option<Value> {
        self.repositories.get(&id).map(|(_, repository)| {
            json!({
                "id": id,
                "full_name": repository.full_name,
                "default_branch": repository.default_branch,
                "private": repository.private,
            })
        })
    }

    fn mint(&mut self, bearer: Option<&str>, id: &str, body: &[u8]) -> Result<Response, Refusal> {
        self.app_authorized(bearer)?;
        let (id, installation) = self.installation_named(id)?;
        if installation.suspended {
            return Err(SUSPENDED);
        }
        let asked: Value = if body.is_empty() {
            json!({})
        } else {
            serde_json::from_slice(body)
                .map_err(|_| Refusal(StatusCode::BAD_REQUEST, "Problems parsing JSON"))?
        };
        let permissions = match asked.get("permissions") {
            None | Some(Value::Null) => installation.permissions.clone(),
            Some(levels) => levels
                .as_object()
                .filter(|levels| {
                    levels
                        .iter()
                        .all(|(name, level)| installation.permissions.get(name) == Some(level))
                })
                .cloned()
                .ok_or(Refusal(
                    StatusCode::UNPROCESSABLE_ENTITY,
                    "The permissions requested are not granted to this installation.",
                ))?,
        };
        let repositories = match asked.get("repository_ids") {
            None | Some(Value::Null) => None,
            Some(ids) => Some(
                ids.as_array()
                    .and_then(|ids| ids.iter().map(Value::as_u64).collect::<Option<Vec<u64>>>())
                    .filter(|ids| {
                        !ids.is_empty() && ids.iter().all(|id| installation.repositories.contains(id))
                    })
                    .ok_or(Refusal(
                        StatusCode::UNPROCESSABLE_ENTITY,
                        "There is at least one repository that does not exist or is not accessible to the parent installation.",
                    ))?,
            ),
        };
        // Overreach: a provider that grants more than asked, for the caller's own check to catch.
        let (permissions, repositories) = if self.token_overreach {
            (
                installation.permissions.clone(),
                Some(installation.repositories.clone()),
            )
        } else {
            (permissions, repositories)
        };
        let expires = now_seconds().saturating_add(INSTALLATION_TOKEN_LIFETIME);
        let mut answer = Map::new();
        answer.insert(
            "expires_at".to_owned(),
            Value::from(
                expires
                    .checked_mul(1_000_000)
                    .and_then(codec::rfc3339_text)
                    .ok_or(NO_RANDOM)?,
            ),
        );
        answer.insert("permissions".to_owned(), Value::Object(permissions));
        answer.insert(
            "repository_selection".to_owned(),
            Value::from(installation.repository_selection.clone()),
        );
        if let Some(ids) = &repositories {
            let listed: Vec<Value> = ids
                .iter()
                .filter_map(|id| self.repository_json(*id))
                .collect();
            answer.insert("repositories".to_owned(), Value::from(listed));
        }
        let token = format!(
            "{INSTALLATION_PREFIX}{}",
            codec::random_value(24).ok_or(NO_RANDOM)?
        );
        answer.insert("token".to_owned(), Value::from(token.clone()));
        self.installation_tokens.insert(
            token,
            Minted {
                installation: id,
                repositories,
                expires,
            },
        );
        Ok((StatusCode::CREATED, Json(Value::Object(answer))).into_response())
    }

    /// The repositories an installation token reaches now: 401 when it is
    /// unknown, expired or its installation deleted, 403 when suspended.
    fn covered(&self, bearer: Option<&str>) -> Result<Vec<u64>, Refusal> {
        let minted = bearer
            .and_then(|token| self.installation_tokens.get(token))
            .ok_or(BAD_CREDENTIALS)?;
        if minted.expires <= now_seconds() {
            return Err(BAD_CREDENTIALS);
        }
        let (_, installation) = self
            .installations
            .get(&minted.installation)
            .ok_or(BAD_CREDENTIALS)?;
        if installation.suspended {
            return Err(SUSPENDED);
        }
        Ok(installation
            .repositories
            .iter()
            .copied()
            .filter(|id| {
                minted
                    .repositories
                    .as_ref()
                    .is_none_or(|ids| ids.contains(id))
            })
            .collect())
    }

    fn installation_repositories(
        &self,
        bearer: Option<&str>,
        query: &Query,
    ) -> Result<Response, Refusal> {
        let listed: Vec<Value> = self
            .covered(bearer)?
            .into_iter()
            .filter_map(|id| self.repository_json(id))
            .collect();
        Ok(reply(
            json!({ "total_count": listed.len(), "repositories": page(listed, query) }),
        ))
    }

    fn readable(
        &self,
        bearer: Option<&str>,
        owner: &str,
        name: &str,
    ) -> Result<(u64, &Repository), Refusal> {
        let full_name = format!("{owner}/{name}");
        let covered: Vec<(u64, &Repository)> = self
            .covered(bearer)?
            .into_iter()
            .filter_map(|id| {
                let (_, repository) = self.repositories.get(&id)?;
                Some((id, repository))
            })
            .collect();
        if let Some(found) = covered.iter().find(|(_, one)| one.full_name == full_name) {
            return Ok(*found);
        }
        // Another repository may have the name since, and is not this token's.
        let taken = self
            .repositories
            .values()
            .any(|(_, one)| one.full_name == full_name);
        let moved = covered
            .iter()
            .any(|(_, one)| one.former.contains(&full_name));
        Err(if moved && !taken { MOVED } else { NOT_FOUND })
    }

    /// A public repository is described to any installation, as GitHub does.
    fn repository(
        &self,
        bearer: Option<&str>,
        owner: &str,
        name: &str,
    ) -> Result<Response, Refusal> {
        let full_name = format!("{owner}/{name}");
        let id = match self.readable(bearer, owner, name) {
            Ok((id, _)) => id,
            Err(refusal) => self
                .repositories
                .iter()
                .find(|(_, (_, one))| one.full_name == full_name && !one.private)
                .map(|(id, _)| *id)
                .ok_or(refusal)?,
        };
        self.repository_json(id).map(reply).ok_or(NOT_FOUND)
    }

    fn commit(
        &self,
        bearer: Option<&str>,
        owner: &str,
        name: &str,
        reference: &str,
    ) -> Result<Response, Refusal> {
        let (_, repository) = self.readable(bearer, owner, name)?;
        // As Git reads a name: `heads/` names a branch and nothing else, and a
        // bare name is a tag's before it is a branch's.
        let branch = reference.strip_prefix("heads/");
        let commit = if branch.is_none() && repository.tag.as_deref() == Some(reference) {
            repository.commits.last()
        } else if branch.unwrap_or(reference) == repository.default_branch {
            repository.commits.first()
        } else {
            repository.commits.iter().find(|one| one.id == reference)
        };
        Ok(reply(json!({ "sha": commit.ok_or(NOT_FOUND)?.id })))
    }

    fn tree(
        &self,
        bearer: Option<&str>,
        owner: &str,
        name: &str,
        sha: &str,
        recursive: bool,
    ) -> Result<Response, Refusal> {
        let (_, repository) = self.readable(bearer, owner, name)?;
        let commit = repository.commits.iter().find(|one| one.id == sha);
        let entries: Vec<Value> = commit
            .ok_or(NOT_FOUND)?
            .tree
            .iter()
            .filter(|entry| {
                recursive
                    || entry
                        .get("path")
                        .and_then(Value::as_str)
                        .is_some_and(|path| !path.contains('/'))
            })
            .cloned()
            .collect();
        Ok(reply(
            json!({ "sha": sha, "truncated": false, "tree": entries }),
        ))
    }

    fn blob(
        &self,
        bearer: Option<&str>,
        owner: &str,
        name: &str,
        sha: &str,
    ) -> Result<Response, Refusal> {
        let (_, repository) = self.readable(bearer, owner, name)?;
        let bytes = repository
            .commits
            .iter()
            .find_map(|one| one.blobs.get(sha))
            .ok_or(NOT_FOUND)?;
        let encoded = base64::engine::general_purpose::STANDARD.encode(bytes);
        // GitHub wraps the base64 at 60 characters, a newline after each line.
        let mut content = encoded
            .as_bytes()
            .chunks(60)
            .map(String::from_utf8_lossy)
            .collect::<Vec<_>>()
            .join("\n");
        content.push('\n');
        Ok(reply(
            json!({ "sha": sha, "size": bytes.len(), "encoding": "base64", "content": content }),
        ))
    }
}
