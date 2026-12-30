//! The local gate for NX-4 (ADR-112): the control plane's asset routes, on a
//! real PostgreSQL (the scratch database of the store's tests) and the
//! loopback GitHub simulator, driven over HTTP as a browser and GitHub would.
//! Positive and negative paths: two tenants, a replayed, tampered or
//! borrowed flow state, an installation the user cannot reach, an
//! installation another workspace holds, wider permissions, an
//! all-repositories installation, unsigned and repeated webhooks, provider
//! failures, and refusals that come before any provider read.
//!
//! The app's key is made at test time with `openssl genrsa`; every row and
//! every account is synthetic; the database and roles are dropped at the end.

// Each test is one scenario, read top to bottom.
#![allow(clippy::too_many_lines)]

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use nv_authority_pg::assets::AssetStore;
use nv_authority_pg::{AuthorityStore, Limits as StoreLimits};
use nv_control_plane::assets::{Assets, Core};
use nv_control_plane::authority::{ACCOUNT_COOKIE, Authority};
use nv_control_plane::lookups::Lookups;
use nv_control_plane::sites::{SitePlane, Sites};
use nv_github::{AppConfig, AppKey, Base, Github, codec};
use nv_github_sim::{Fault, Sim, router as sim_router};
use serde_json::{Value, json};
use sqlx::Connection;

#[path = "../../../crates/nv-authority-pg/tests/common/mod.rs"]
mod common;

use common::{
    ASSET_WRITES, Account, Failure, Outcome, Scratch, account, new_lineage, session, value_of,
};

const CLIENT_SECRET: &str = "sim-client-secret-0123456789";
const WEBHOOK_SECRET: &str = "sim-webhook-secret-0123456789";
const WORKER_SECRET: &str = "sim-worker-secret-0123456789-0123456789";
/// The master of the credential fingerprints.
const SECRET_KEY: &str = "sim-credential-master-0123456789-0123456789";
/// The ruleset digest the test worker declares, as Uranus's ENGINE.ruleset would be.
const RULESET: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

/// A worker's claim, declaring Uranus 3.0.0 and the test ruleset.
fn claim_body() -> String {
    json!({ "worker": "test-worker", "engine": { "version": "3.0.0", "ruleset": RULESET } })
        .to_string()
}

fn app_key() -> Result<String, Failure> {
    let made = Command::new("openssl")
        .args(["genrsa", "-traditional", "2048"])
        .stderr(Stdio::null())
        .output()?;
    if !made.status.success() {
        return Err("openssl genrsa failed".into());
    }
    Ok(String::from_utf8(made.stdout)?)
}

/// One HTTP/1.1 exchange on a fresh connection, no redirect followed.
struct Answer {
    status: u16,
    location: String,
    body: Value,
    text: String,
}

async fn http(
    address: SocketAddr,
    method: &'static str,
    target: &str,
    cookie: Option<&str>,
    headers: &[(&str, &str)],
    body: &str,
) -> Result<Answer, Failure> {
    use std::fmt::Write as _;
    let mut request = format!(
        "{method} {target} HTTP/1.1\r\nHost: {address}\r\nConnection: close\r\nContent-Length: {}\r\n",
        body.len()
    );
    if let Some(value) = cookie {
        let _ = write!(request, "Cookie: {ACCOUNT_COOKIE}={value}\r\n");
    }
    for (name, value) in headers {
        let _ = write!(request, "{name}: {value}\r\n");
    }
    request.push_str("\r\n");
    request.push_str(body);
    let raw = tokio::task::spawn_blocking(move || -> Result<String, std::io::Error> {
        let mut stream = TcpStream::connect(address)?;
        stream.set_read_timeout(Some(Duration::from_secs(20)))?;
        stream.write_all(request.as_bytes())?;
        let mut answer = String::new();
        stream.read_to_string(&mut answer)?;
        Ok(answer)
    })
    .await??;
    let (head, payload) = raw.split_once("\r\n\r\n").unwrap_or((&raw, ""));
    let status = head
        .split(' ')
        .nth(1)
        .and_then(|code| code.parse().ok())
        .ok_or("an HTTP status")?;
    let location = head
        .lines()
        .find_map(|line| {
            line.split_once(':')
                .filter(|(name, _)| name.eq_ignore_ascii_case("location"))
                .map(|(_, value)| value.trim().to_owned())
        })
        .unwrap_or_default();
    let body = serde_json::from_str(payload.trim()).unwrap_or(Value::Null);
    Ok(Answer {
        status,
        location,
        body,
        text: payload.to_owned(),
    })
}

/// The path and query of a URL on `base`, or the URL itself.
fn local(url: &str, base: &str) -> String {
    url.strip_prefix(base).unwrap_or(url).to_owned()
}

struct Gate {
    scratch: Scratch,
    sim: Sim,
    sim_address: SocketAddr,
    sim_base: String,
    plane: SocketAddr,
    plane_base: String,
    /// The same plane over the same store, in a deployment that allows no lookups and makes no scan of its own.
    dark: SocketAddr,
    /// The plane's routes, to drive one request in process and cut it.
    routes: axum::Router,
    /// The repository half those routes serve, to compose others from.
    assets: Assets,
    /// What the plane asked the dependency sources' stand-in, in order.
    outbound: Arc<Mutex<Vec<String>>>,
    /// Whether a claim found the schema moved, and the plane is to stop.
    schema_moved: tokio::sync::watch::Receiver<bool>,
}

/// The recorded answers of the four sources (test/fixtures/dependency-lookups),
/// served per host as the plane's loopback base addresses them; a request
/// that carried credentials or a cookie is marked. `moved` is redirected,
/// `throttled` refused for its rate, and `slow` answered only after five seconds.
fn sources(
    request: &axum::extract::Request,
    seen: &Mutex<Vec<String>>,
) -> axum::response::Response {
    use axum::response::IntoResponse;
    let (method, path) = (request.method().to_string(), request.uri().to_string());
    let credentials = request.headers().keys().any(|name| {
        let name = name.as_str();
        name == "authorization" || name == "cookie" || name.starts_with("x-nv")
    });
    if let Ok(mut seen) = seen.lock() {
        seen.push(format!(
            "{method} {path}{}",
            if credentials { " +credentials" } else { "" }
        ));
    }
    let file = match (method.as_str(), path.as_str()) {
        ("POST", "/api.osv.dev/v1/querybatch") => "osv-querybatch.json".to_owned(),
        ("GET", p) if p.starts_with("/api.osv.dev/v1/vulns/") => {
            format!("osv-vuln-{}.json", &p["/api.osv.dev/v1/vulns/".len()..])
        }
        ("GET", "/api.deps.dev/v3/systems/npm/packages/lodash/versions/4.17.20") => {
            "deps-dev-lodash-4.17.20.json".to_owned()
        }
        ("GET", p) if p.contains("/packages/moved/") => {
            return (
                axum::http::StatusCode::FOUND,
                [("location", "/evil.example/stolen")],
            )
                .into_response();
        }
        ("GET", p) if p.contains("/packages/throttled/") => {
            return axum::http::StatusCode::TOO_MANY_REQUESTS.into_response();
        }
        ("GET", p) if p.starts_with("/api.first.org/data/v1/epss?") => "epss.json".to_owned(),
        ("HEAD", "/pypi.org/pypi/pyyaml/json") => {
            return axum::http::StatusCode::OK.into_response();
        }
        ("GET", "/www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json") => {
            "kev-subset.json".to_owned()
        }
        _ => return axum::http::StatusCode::NOT_FOUND.into_response(),
    };
    let root = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../../test/fixtures/dependency-lookups/"
    );
    match std::fs::read(format!("{root}{file}")) {
        Ok(bytes) => ([("content-type", "application/json")], bytes).into_response(),
        Err(_) => axum::http::StatusCode::NOT_FOUND.into_response(),
    }
}

/// What `octo-owner/alpha` declares: the packages the plane lets a worker ask about.
const PACKAGE_JSON: &str = r#"{"dependencies":{"express":"^4.17.1","lodash":"4.17.20","minimist":"1.2.5","moved":"1.0.0","throttled":"1.0.0","unheard-of":"1.0.0","slow":"1.0.0","withheld":"1.0.0"}}"#;
const REQUIREMENTS: &str = "PyYAML==6.0.1\n";

fn scenario(plane_base: &str, overreach: bool) -> Value {
    let files = |name: &str| json!([{ "path": "README.md", "content": format!("# {name}\n") }, { "path": "src/app.js", "content": "export const answer = 42;\n" }]);
    let mut declaring = files("alpha");
    if let Some(all) = declaring.as_array_mut() {
        all.push(json!({ "path": "tools/package.json", "content": PACKAGE_JSON }));
        all.push(json!({ "path": "tools/requirements.txt", "content": REQUIREMENTS }));
    }
    json!({
        "app_id": 42,
        "app_slug": "nebulavisory-dev",
        "client_id": "Iv1simclient",
        "client_secret": CLIENT_SECRET,
        "setup_url": format!("{plane_base}/api/assets/v1/connections/github/setup"),
        "users": [
            { "id": 900, "login": "octo-owner", "installations": [7, 9, 10] },
            { "id": 901, "login": "someone-else", "installations": [8] }
        ],
        "install_as": { "user": 900, "installation": 7 },
        "installations": [
            { "id": 7, "account": { "id": 900, "login": "octo-owner", "type": "User" }, "repository_selection": "selected",
              "permissions": { "contents": "read", "metadata": "read" }, "suspended": false, "repositories": [101, 102] },
            { "id": 8, "account": { "id": 901, "login": "someone-else", "type": "User" }, "repository_selection": "selected",
              "permissions": { "contents": "read", "metadata": "read" }, "suspended": false, "repositories": [201] },
            { "id": 9, "account": { "id": 900, "login": "octo-owner", "type": "User" }, "repository_selection": "all",
              "permissions": { "contents": "read", "metadata": "read" }, "suspended": false, "repositories": [101, 102] },
            // An organization's, which octo-owner reaches as a collaborator on one repository and does not administer.
            { "id": 10, "account": { "id": 950, "login": "octo-org", "type": "Organization" }, "repository_selection": "selected",
              "permissions": { "contents": "read", "metadata": "read" }, "suspended": false, "repositories": [301] }
        ],
        "repositories": [
            { "id": 101, "full_name": "octo-owner/alpha", "default_branch": "main", "private": true, "files": declaring },
            { "id": 102, "full_name": "octo-owner/beta", "default_branch": "main", "private": false, "files": files("beta") },
            { "id": 201, "full_name": "someone-else/gamma", "default_branch": "main", "private": true, "files": files("gamma") },
            { "id": 301, "full_name": "octo-org/delta", "default_branch": "main", "private": true, "files": files("delta") }
        ],
        "token_overreach": overreach
    })
}

async fn start() -> Result<(Gate, Account, String, Account, String), Failure> {
    start_with(false).await
}

/// The gate, its provider granting more than asked when `overreach`.
async fn start_with(overreach: bool) -> Result<(Gate, Account, String, Account, String), Failure> {
    let mut scratch = Scratch::new().await?;
    let reader = scratch.reader().await?;
    let writer = scratch.role(&ASSET_WRITES).await?;
    let mut owner = scratch.owner().await?;
    let (alice, bob) = (account(&mut owner).await?, account(&mut owner).await?);
    let (alice_value, bob_value) = (value_of(None), value_of(None));
    session(
        &mut owner,
        &alice,
        &alice_value,
        &new_lineage(),
        Some("10 minutes"),
        "12 hours",
    )
    .await?;
    session(
        &mut owner,
        &bob,
        &bob_value,
        &new_lineage(),
        Some("10 minutes"),
        "12 hours",
    )
    .await?;
    owner.close().await?;

    let key_pem = app_key()?;
    let key = AppKey::from_pem(&key_pem).ok_or("the app key")?;
    let sim_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let sim_address = sim_listener.local_addr()?;
    let sim_base = format!("http://{sim_address}");
    let plane_listener =
        nv_control_plane::listen("127.0.0.1:0".parse()?, &nv_control_plane::Limits::DEFAULT)?;
    let plane = plane_listener.local_addr()?;
    let plane_base = format!("http://{plane}");
    let sim = Sim::new(scenario(&plane_base, overreach), key.public_der())?;
    let app = sim_router(sim.clone());
    tokio::spawn(async move {
        let _ = axum::serve(sim_listener, app).await;
    });

    let sessions = AuthorityStore::connect_lazy(&reader, StoreLimits::DEFAULT)
        .map_err(|e| format!("{e:?}"))?;
    let store = AssetStore::connect_lazy_in(&writer, "public", StoreLimits::DEFAULT)
        .map_err(|e| format!("{e:?}"))?;
    store.verify_role().await.map_err(|e| format!("{e:?}"))?;
    store
        .register_issuer(42, "nebulavisory-dev")
        .await
        .map_err(|e| format!("{e:?}"))?;
    let base = || Base::parse(&sim_base, true).ok_or("the simulator's base");
    let config = AppConfig::new(
        42,
        "nebulavisory-dev",
        "Iv1simclient",
        CLIENT_SECRET,
        &key_pem,
        WEBHOOK_SECRET,
        base()?,
        base()?,
    )
    .ok_or("the app's configuration")?;
    let github = Github::new(config, Duration::from_secs(2)).map_err(|e| format!("{e:?}"))?;
    let outbound: Arc<Mutex<Vec<String>>> = Arc::default();
    let fixture_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let fixture_base = format!("http://{}", fixture_listener.local_addr()?);
    let seen = outbound.clone();
    let fixtures = axum::Router::new().fallback(move |request: axum::extract::Request| {
        let seen = seen.clone();
        async move {
            let answer = sources(&request, &seen);
            if request.uri().path().contains("/packages/slow/") {
                tokio::time::sleep(Duration::from_secs(5)).await;
            }
            if request.uri().path().contains("/packages/withheld/") {
                tokio::time::sleep(Duration::from_secs(2)).await;
            }
            answer
        }
    });
    tokio::spawn(async move {
        let _ = axum::serve(fixture_listener, fixtures).await;
    });
    let core = Core {
        sessions: sessions.clone(),
        cookie: ACCOUNT_COOKIE,
        store,
    };
    let assets = Assets::new(core, github, plane_base.clone())
        .with_worker_secret(WORKER_SECRET)
        .with_ruleset_pin(RULESET);
    let dark_listener =
        nv_control_plane::listen("127.0.0.1:0".parse()?, &nv_control_plane::Limits::DEFAULT)?;
    let dark = dark_listener.local_addr()?;
    let dark_routes = nv_control_plane::router_for(
        Some(Authority::new(sessions.clone(), false)),
        Some(assets.clone().with_automatic_scans(false)),
        None,
    );
    tokio::spawn(async move {
        nv_control_plane::serve(
            dark_listener,
            dark_routes,
            &nv_control_plane::Limits::DEFAULT,
            std::future::pending(),
        )
        .await;
    });
    // The dark plane has no credential key either: its claims lend none.
    let assets = assets
        .with_scan_secret_key(SECRET_KEY)
        .with_lookups(Lookups::new(Some(&fixture_base))?);
    assert!(!format!("{assets:?}").contains(SECRET_KEY));
    let schema_moved = assets.schema_moved();
    let routes = nv_control_plane::router_for(
        Some(Authority::new(sessions, false)),
        Some(assets.clone()),
        None,
    );
    let served = routes.clone();
    tokio::spawn(async move {
        nv_control_plane::serve(
            plane_listener,
            served,
            &nv_control_plane::Limits::DEFAULT,
            std::future::pending(),
        )
        .await;
    });
    Ok((
        Gate {
            scratch,
            sim,
            sim_address,
            sim_base,
            plane,
            plane_base,
            dark,
            routes,
            assets,
            outbound,
            schema_moved,
        },
        alice,
        alice_value,
        bob,
        bob_value,
    ))
}

impl Gate {
    async fn plane(
        &self,
        method: &'static str,
        target: &str,
        cookie: Option<&str>,
    ) -> Result<Answer, Failure> {
        http(
            self.plane,
            method,
            &local(target, &self.plane_base),
            cookie,
            &[],
            "",
        )
        .await
    }

    async fn sim_get(&self, url: &str) -> Result<Answer, Failure> {
        http(
            self.sim_address,
            "GET",
            &local(url, &self.sim_base),
            None,
            &[],
            "",
        )
        .await
    }

    /// A connect flow up to GitHub's redirect to the setup URL: the setup URL.
    async fn to_setup(&self, cookie: &str) -> Result<String, Failure> {
        let started = self
            .plane(
                "POST",
                "/api/assets/v1/connections/github/start",
                Some(cookie),
            )
            .await?;
        assert_eq!(started.status, 200, "{:?}", started.body);
        let install = started
            .body
            .get("location")
            .and_then(Value::as_str)
            .ok_or("an install URL")?
            .to_owned();
        assert!(
            install.starts_with(&format!(
                "{}/apps/nebulavisory-dev/installations/new?state=",
                self.sim_base
            )),
            "{install}"
        );
        let installed = self.sim_get(&install).await?;
        assert_eq!(installed.status, 302);
        Ok(installed.location)
    }

    /// From the setup URL on, as the browser follows it: the callback URL.
    async fn to_callback(&self, setup: &str, cookie: &str) -> Result<String, Failure> {
        let authorize = self.plane("GET", setup, Some(cookie)).await?;
        assert_eq!(authorize.status, 303, "{}", authorize.location);
        assert!(
            authorize.location.contains("code_challenge_method=S256"),
            "{}",
            authorize.location
        );
        let back = self.sim_get(&authorize.location).await?;
        assert_eq!(back.status, 302);
        Ok(back.location)
    }

    async fn overview(&self, cookie: &str) -> Result<Value, Failure> {
        let answer = self
            .plane("GET", "/api/assets/v1/overview", Some(cookie))
            .await?;
        assert_eq!(answer.status, 200, "{:?}", answer.body);
        Ok(answer.body)
    }

    async fn worker(
        &self,
        method: &'static str,
        target: &str,
        lease: Option<&str>,
        body: &str,
    ) -> Result<Answer, Failure> {
        let mut headers = vec![
            ("X-NV-Worker", WORKER_SECRET),
            ("Content-Type", "application/json"),
        ];
        if let Some(lease) = lease {
            headers.push(("X-NV-Lease", lease));
        }
        http(self.plane, method, target, None, &headers, body).await
    }

    /// A well-formed lookup, under `lease`, to the plane that allows none.
    async fn dark_lookup(&self, scan_id: &str, lease: &str) -> Result<Answer, Failure> {
        let body = json!({ "kind": "osv_query", "identifiers": [
            { "ecosystem": "npm", "name": "lodash", "version": "4.17.20" }] });
        http(
            self.dark,
            "POST",
            &format!("/internal/scans/v1/{scan_id}/lookups"),
            None,
            &[
                ("X-NV-Worker", WORKER_SECRET),
                ("Content-Type", "application/json"),
                ("X-NV-Lease", lease),
            ],
            &body.to_string(),
        )
        .await
    }

    async fn webhook(
        &self,
        event: &str,
        delivery: &str,
        payload: &Value,
        signed: bool,
    ) -> Result<Answer, Failure> {
        let body = payload.to_string();
        let signature = if signed {
            codec::webhook_signature(WEBHOOK_SECRET.as_bytes(), body.as_bytes())
        } else {
            "sha256=00".to_owned()
        };
        http(
            self.plane,
            "POST",
            "/api/assets/v1/webhooks/github",
            None,
            &[
                ("X-GitHub-Event", event),
                ("X-GitHub-Delivery", delivery),
                ("X-Hub-Signature-256", &signature),
                ("Content-Type", "application/json"),
            ],
            &body,
        )
        .await
    }
}

fn landing(outcome: &str) -> String {
    format!("{}?connection={outcome}", nv_control_plane::assets::LANDING)
}

fn at<'a>(value: &'a Value, path: &[&str]) -> &'a Value {
    path.iter()
        .fold(value, |value, key| value.get(*key).unwrap_or(&Value::Null))
}

fn first_connection(overview: &Value) -> Value {
    at(overview, &["connections"])
        .as_array()
        .and_then(|all| all.first())
        .cloned()
        .unwrap_or(Value::Null)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_owner_connects_selects_and_disconnects_and_every_tamper_is_refused() -> Outcome {
    let (gate, alice, alice_cookie, bob, bob_cookie) = start().await?;
    // Signed out: refused, and GitHub is never asked.
    let before = gate.sim.requests().len();
    assert_eq!(
        gate.plane("GET", "/api/assets/v1/overview", None)
            .await?
            .status,
        401
    );
    assert_eq!(
        gate.plane(
            "POST",
            "/api/assets/v1/connections/github/start",
            Some("not-a-session")
        )
        .await?
        .status,
        401
    );

    let setup = gate.to_setup(&alice_cookie).await?;
    assert!(setup.contains("installation_id=7"), "{setup}");
    // Another session cannot use alice's state, nor a state that was changed.
    let borrowed = gate.plane("GET", &setup, Some(&bob_cookie)).await?;
    assert_eq!(borrowed.location, landing("refused"));
    let tampered = setup.replace("state=", "state=x");
    assert_eq!(
        gate.plane("GET", &tampered, Some(&alice_cookie))
            .await?
            .location,
        landing("refused")
    );
    // GitHub's redirect comes from GitHub's site, so the browser leaves the
    // Strict cookie out: the plane answers a page of its own origin that
    // loads the same address again, resumed, and consumes nothing.
    let bare = gate.plane("GET", &setup, None).await?;
    assert_eq!(bare.status, 200, "{}", bare.text);
    let again = format!(
        "{}&amp;resumed=1",
        local(&setup, &gate.plane_base).replace('&', "&amp;")
    );
    assert!(
        bare.text
            .contains(&format!("http-equiv=\"refresh\" content=\"0;url={again}\"")),
        "{}",
        bare.text
    );
    assert!(bare.location.is_empty(), "the page, not a redirect");
    let hostile = gate.plane("GET", &format!("{setup}&x='%22"), None).await?;
    assert!(
        hostile.text.contains("x=&#39;%22&amp;resumed=1\"") && !hostile.text.contains("x='"),
        "what the page repeats is escaped: {}",
        hostile.text
    );
    let resumed = gate
        .plane("GET", &format!("{setup}&resumed=1"), None)
        .await?;
    assert_eq!(
        resumed.location,
        landing("refused"),
        "a resumed request without the cookie is refused, never bounced again"
    );
    for spelled in ["resumed=0", "resumed=1&resumed=1", "resumed"] {
        assert_eq!(
            gate.plane("GET", &format!("{setup}&{spelled}"), None)
                .await?
                .location,
            landing("refused"),
            "however `resumed` is spelled, it is not bounced again: {spelled}"
        );
    }
    let bare_callback = gate
        .plane(
            "GET",
            "/api/assets/v1/connections/github/callback?code=c&state=s",
            None,
        )
        .await?;
    assert!(
        bare_callback
            .text
            .contains("callback?code=c&amp;state=s&amp;resumed=1"),
        "{}",
        bare_callback.text
    );
    assert_eq!(
        gate.sim.requests().len(),
        before + 1,
        "only the browser's own install page reached GitHub"
    );
    // Bob's attempt consumed nothing of alice's: her state still works, once.
    let callback = gate.to_callback(&setup, &alice_cookie).await?;
    assert_eq!(
        gate.plane("GET", &setup, Some(&alice_cookie))
            .await?
            .location,
        landing("refused"),
        "a used install state"
    );
    let connected = gate.plane("GET", &callback, Some(&alice_cookie)).await?;
    assert_eq!(connected.location, landing("connected"));
    assert_eq!(
        gate.plane("GET", &callback, Some(&alice_cookie))
            .await?
            .location,
        landing("refused"),
        "a replayed callback"
    );

    let overview = gate.overview(&alice_cookie).await?;
    let connection = first_connection(&overview);
    assert_eq!(
        (
            at(&connection, &["state"]),
            at(&connection, &["installationId"])
        ),
        (&json!("verified"), &json!(7))
    );
    let repositories = at(&overview, &["repositories"])
        .as_array()
        .cloned()
        .unwrap_or_default();
    assert_eq!(
        repositories
            .iter()
            .map(|one| at(one, &["fullName"]).clone())
            .collect::<Vec<_>>(),
        [json!("octo-owner/alpha"), json!("octo-owner/beta")]
    );
    assert!(
        gate.overview(&bob_cookie)
            .await?
            .get("repositories")
            .and_then(Value::as_array)
            .is_some_and(Vec::is_empty),
        "another tenant sees nothing"
    );
    let connection_id = at(&connection, &["connectionId"])
        .as_str()
        .ok_or("a connection id")?
        .to_owned();
    let alpha = at(repositories.first().ok_or("alpha")?, &["assetId"])
        .as_str()
        .ok_or("an asset id")?
        .to_owned();

    // The same GitHub user binding installation 7 to bob's workspace: held by alice's.
    let setup = gate.to_setup(&bob_cookie).await?;
    let callback = gate.to_callback(&setup, &bob_cookie).await?;
    assert_eq!(
        gate.plane("GET", &callback, Some(&bob_cookie))
            .await?
            .location,
        landing("refused"),
        "claimed elsewhere"
    );

    // A redirect that claims an installation the user cannot reach.
    let setup = gate
        .to_setup(&alice_cookie)
        .await?
        .replace("installation_id=7", "installation_id=8");
    let callback = gate.to_callback(&setup, &alice_cookie).await?;
    assert_eq!(
        gate.plane("GET", &callback, Some(&alice_cookie))
            .await?
            .location,
        landing("refused"),
        "not the user's installation"
    );
    // An installation the user reaches but does not administer -- an organization's,
    // seen through a collaborator's access -- is refused, and nothing holds it.
    let setup = gate
        .to_setup(&alice_cookie)
        .await?
        .replace("installation_id=7", "installation_id=10");
    let callback = gate.to_callback(&setup, &alice_cookie).await?;
    assert_eq!(
        gate.plane("GET", &callback, Some(&alice_cookie))
            .await?
            .location,
        landing("account"),
        "an account the user does not administer"
    );
    let mut owner = gate.scratch.owner().await?;
    let held: i64 =
        sqlx::query_scalar("SELECT count(*) FROM nv_asset_connections WHERE installation_id = 10")
            .fetch_one(&mut owner)
            .await?;
    owner.close().await?;
    assert_eq!(
        held, 0,
        "no workspace holds the organization's installation"
    );

    // Selecting: the owner may; another tenant's principal may not, and GitHub is not asked.
    let before = gate.sim.requests().len();
    assert_eq!(
        gate.plane(
            "POST",
            &format!("/api/assets/v1/repositories/{alpha}/select"),
            Some(&bob_cookie)
        )
        .await?
        .status,
        404
    );
    assert_eq!(
        gate.plane(
            "POST",
            &format!("/api/assets/v1/connections/{connection_id}/verify"),
            Some(&bob_cookie)
        )
        .await?
        .status,
        404
    );
    assert_eq!(
        gate.plane(
            "POST",
            &format!("/api/assets/v1/connections/{connection_id}/disconnect"),
            Some(&bob_cookie)
        )
        .await?
        .status,
        404
    );
    assert_eq!(
        gate.sim.requests().len(),
        before,
        "denial precedes any provider read"
    );
    let selected = gate
        .plane(
            "POST",
            &format!("/api/assets/v1/repositories/{alpha}/select"),
            Some(&alice_cookie),
        )
        .await?;
    assert_eq!(selected.status, 200, "{:?}", selected.body);

    // Wider permissions: verifying again fails the connection; selection is refused.
    gate.sim.update_installation(
        7,
        &json!({ "permissions": { "contents": "write", "metadata": "read" } }),
    )?;
    let wider = gate
        .plane(
            "POST",
            &format!("/api/assets/v1/connections/{connection_id}/verify"),
            Some(&alice_cookie),
        )
        .await?;
    assert_eq!(
        (wider.status, at(&wider.body, &["reason"])),
        (200, &json!("permissions_exceed"))
    );
    let beta = at(repositories.get(1).ok_or("beta")?, &["assetId"])
        .as_str()
        .ok_or("an asset id")?
        .to_owned();
    assert_eq!(
        gate.plane(
            "POST",
            &format!("/api/assets/v1/repositories/{beta}/select"),
            Some(&alice_cookie)
        )
        .await?
        .status,
        409
    );
    gate.sim.update_installation(
        7,
        &json!({ "permissions": { "contents": "read", "metadata": "read" } }),
    )?;
    let restored = gate
        .plane(
            "POST",
            &format!("/api/assets/v1/connections/{connection_id}/verify"),
            Some(&alice_cookie),
        )
        .await?;
    assert_eq!(at(&restored.body, &["state"]), &json!("verified"));

    // Another account behind the installation fails the connection, and the
    // refused answer does not become the next verification's expectation.
    gate.sim.update_installation(
        7,
        &json!({ "account": { "id": 950, "login": "octo-org", "type": "Organization" } }),
    )?;
    for attempt in ["first", "second"] {
        let changed = gate
            .plane(
                "POST",
                &format!("/api/assets/v1/connections/{connection_id}/verify"),
                Some(&alice_cookie),
            )
            .await?;
        assert_eq!(
            (
                at(&changed.body, &["state"]),
                at(&changed.body, &["reason"])
            ),
            (&json!("failed"), &json!("account_changed")),
            "{attempt} verification"
        );
    }
    gate.sim.update_installation(
        7,
        &json!({ "account": { "id": 900, "login": "octo-owner", "type": "User" } }),
    )?;
    let back = gate
        .plane(
            "POST",
            &format!("/api/assets/v1/connections/{connection_id}/verify"),
            Some(&alice_cookie),
        )
        .await?;
    assert_eq!(
        at(&back.body, &["state"]),
        &json!("verified"),
        "the account it was bound for"
    );

    // Provider failures: a server error, a spent rate limit or a timeout asks
    // again later; an installation the app can no longer see fences the connection.
    for fault in [
        Fault::Status(503),
        Fault::Status(429),
        Fault::Delay(Duration::from_secs(3)),
    ] {
        gate.sim.set_fault("/app/installations", fault, 1);
        assert_eq!(
            gate.plane(
                "POST",
                &format!("/api/assets/v1/connections/{connection_id}/verify"),
                Some(&alice_cookie)
            )
            .await?
            .status,
            502,
            "{fault:?}"
        );
    }
    gate.sim
        .set_fault("/app/installations", Fault::Status(404), 1);
    assert_eq!(
        gate.plane(
            "POST",
            &format!("/api/assets/v1/connections/{connection_id}/verify"),
            Some(&alice_cookie)
        )
        .await?
        .status,
        409
    );
    assert_eq!(
        at(
            &first_connection(&gate.overview(&alice_cookie).await?),
            &["state"]
        ),
        &json!("stale")
    );
    let back = gate
        .plane(
            "POST",
            &format!("/api/assets/v1/connections/{connection_id}/verify"),
            Some(&alice_cookie),
        )
        .await?;
    assert_eq!(at(&back.body, &["state"]), &json!("verified"));

    // Disconnected: revoked, authorities ended; the installation is free again.
    assert_eq!(
        gate.plane(
            "POST",
            &format!("/api/assets/v1/connections/{connection_id}/disconnect"),
            Some(&alice_cookie)
        )
        .await?
        .status,
        200
    );
    let ended = gate.overview(&alice_cookie).await?;
    assert_eq!(at(&first_connection(&ended), &["state"]), &json!("revoked"));
    assert!(
        at(&ended, &["repositories"])
            .as_array()
            .is_some_and(|all| all
                .iter()
                .all(|one| at(one, &["selected"]) == &json!(false)))
    );
    let setup = gate.to_setup(&bob_cookie).await?;
    let callback = gate.to_callback(&setup, &bob_cookie).await?;
    assert_eq!(
        gate.plane("GET", &callback, Some(&bob_cookie))
            .await?
            .location,
        landing("connected"),
        "free after a disconnect"
    );

    // No consumed state keeps its verifier.
    let mut owner = gate.scratch.owner().await?;
    let verifiers: i64 = sqlx::query_scalar("SELECT count(*) FROM nv_asset_connect_states WHERE consumed_at IS NOT NULL AND verifier IS NOT NULL").fetch_one(&mut owner).await?;
    owner.close().await?;
    assert_eq!(verifiers, 0);
    drop((alice, bob));
    only_reads_and_token_exchanges(&gate.sim);
    gate.scratch.drop().await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn webhooks_are_signed_applied_once_and_an_all_repositories_install_is_held() -> Outcome {
    let (gate, alice, alice_cookie, _bob, _bob_cookie) = start().await?;
    let setup = gate.to_setup(&alice_cookie).await?;
    let callback = gate.to_callback(&setup, &alice_cookie).await?;
    assert_eq!(
        gate.plane("GET", &callback, Some(&alice_cookie))
            .await?
            .location,
        landing("connected")
    );
    let overview = gate.overview(&alice_cookie).await?;
    let alpha = at(
        at(&overview, &["repositories"])
            .as_array()
            .and_then(|all| all.first())
            .ok_or("alpha")?,
        &["assetId"],
    )
    .as_str()
    .ok_or("an asset id")?
    .to_owned();
    assert_eq!(
        gate.plane(
            "POST",
            &format!("/api/assets/v1/repositories/{alpha}/select"),
            Some(&alice_cookie)
        )
        .await?
        .status,
        200
    );

    let removed = json!({ "action": "removed", "installation": { "id": 7 }, "repositories_removed": [{ "id": 101 }] });
    assert_eq!(
        gate.webhook("installation_repositories", "delivery-1", &removed, false)
            .await?
            .status,
        401,
        "unsigned"
    );
    assert_eq!(
        gate.webhook("installation_repositories", "delivery-1", &removed, true)
            .await?
            .status,
        202
    );
    assert_eq!(
        gate.webhook("installation_repositories", "delivery-1", &removed, true)
            .await?
            .status,
        202,
        "a redelivery"
    );
    let after = gate.overview(&alice_cookie).await?;
    let alpha_now = at(&after, &["repositories"])
        .as_array()
        .and_then(|all| {
            all.iter()
                .find(|one| at(one, &["assetId"]) == &json!(alpha))
        })
        .cloned()
        .ok_or("alpha")?;
    assert_eq!(
        (at(&alpha_now, &["presence"]), at(&alpha_now, &["selected"])),
        (&json!("removed"), &json!(false))
    );
    gate.sim
        .update_installation(7, &json!({ "repositories": [102] }))?;
    // Signed with another secret: refused before anything is recorded.
    let forged_body = removed.to_string();
    let forged_signature =
        codec::webhook_signature(b"another-webhook-secret-0123456789", forged_body.as_bytes());
    let forged = http(
        gate.plane,
        "POST",
        "/api/assets/v1/webhooks/github",
        None,
        &[
            ("X-GitHub-Event", "installation_repositories"),
            ("X-GitHub-Delivery", "delivery-forged"),
            ("X-Hub-Signature-256", &forged_signature),
            ("Content-Type", "application/json"),
        ],
        &forged_body,
    )
    .await?;
    assert_eq!(
        (forged.status, at(&forged.body, &["code"])),
        (401, &json!("WEBHOOK_SIGNATURE"))
    );
    // What a webhook may change: each repository's presence and selection,
    // and the grants.
    let standing = |overview: &Value| -> Vec<Value> {
        at(overview, &["repositories"])
            .as_array()
            .map_or_else(Vec::new, |all| {
                all.iter()
                    .map(|one| {
                        json!([
                            at(one, &["assetId"]),
                            at(one, &["presence"]),
                            at(one, &["selected"])
                        ])
                    })
                    .collect()
            })
    };
    let grants = || async {
        let mut owner = gate.scratch.owner().await?;
        let rows: Option<String> = sqlx::query_scalar(
            "SELECT string_agg(state || ':' || authority_id::text, ',' ORDER BY authority_id) FROM nv_asset_grants",
        )
        .fetch_one(&mut owner)
        .await?;
        owner.close().await?;
        Ok::<_, Failure>(rows)
    };
    let (before, held) = (
        standing(&gate.overview(&alice_cookie).await?),
        grants().await?,
    );
    // 'added' naming a repository GitHub does not list: the plane asks GitHub
    // again, and nothing widens. The same signed body under a new delivery id
    // is applied again, and again only asks GitHub.
    let added = json!({ "action": "added", "installation": { "id": 7 }, "repositories_added": [{ "id": 999 }] });
    for delivery in ["delivery-added", "delivery-added-replayed"] {
        assert_eq!(
            gate.webhook("installation_repositories", delivery, &added, true)
                .await?
                .status,
            202
        );
        assert_eq!(
            standing(&gate.overview(&alice_cookie).await?),
            before,
            "{delivery}"
        );
        assert_eq!(grants().await?, held, "{delivery}");
    }
    // A captured signed body replayed under a new delivery id is applied
    // again, by design: GitHub's redeliveries keep their delivery id, and a
    // refusal by the body's digest could drop a later removal whose body is
    // the same. Bodies only narrow, or make the plane ask GitHub again, so a
    // replay can take away what GitHub has since given back, never give.
    gate.sim
        .update_installation(7, &json!({ "repositories": [101, 102] }))?;
    let readded = json!({ "action": "added", "installation": { "id": 7 }, "repositories_added": [{ "id": 101 }] });
    assert_eq!(
        gate.webhook(
            "installation_repositories",
            "delivery-readded",
            &readded,
            true
        )
        .await?
        .status,
        202
    );
    let presence = |overview: &Value| {
        at(overview, &["repositories"])
            .as_array()
            .and_then(|all| {
                all.iter()
                    .find(|one| at(one, &["assetId"]) == &json!(alpha))
            })
            .map(|one| {
                (
                    at(one, &["presence"]).clone(),
                    at(one, &["selected"]).clone(),
                )
            })
    };
    assert_eq!(
        presence(&gate.overview(&alice_cookie).await?),
        Some((json!("listed"), json!(false))),
        "GitHub lists alpha again: listed, and not selected again by itself"
    );
    assert_eq!(
        gate.webhook(
            "installation_repositories",
            "delivery-1-replayed",
            &removed,
            true
        )
        .await?
        .status,
        202
    );
    assert_eq!(
        presence(&gate.overview(&alice_cookie).await?),
        Some((json!("removed"), json!(false))),
        "the replay narrows again"
    );
    // A signed body sent again under another event's name takes no effect.
    let relabelled =
        json!({ "action": "deleted", "installation": { "id": 7 }, "repository": { "id": 102 } });
    assert_eq!(
        gate.webhook("installation", "delivery-relabelled", &relabelled, true)
            .await?
            .status,
        202
    );
    assert_eq!(
        at(
            &first_connection(&gate.overview(&alice_cookie).await?),
            &["state"]
        ),
        &json!("verified"),
        "a repository's body is not an installation's deletion"
    );
    let suspended = json!({ "action": "suspend", "installation": { "id": 7 } });
    assert_eq!(
        gate.webhook("installation", "delivery-2", &suspended, true)
            .await?
            .status,
        202
    );
    assert_eq!(
        at(
            &first_connection(&gate.overview(&alice_cookie).await?),
            &["state"]
        ),
        &json!("stale")
    );
    let malformed = gate
        .webhook("installation", "bad delivery", &suspended, true)
        .await?;
    assert_eq!(malformed.status, 400);
    let mut owner = gate.scratch.owner().await?;
    let deliveries: i64 = sqlx::query_scalar("SELECT count(*) FROM nv_asset_webhook_deliveries")
        .fetch_one(&mut owner)
        .await?;
    owner.close().await?;
    assert_eq!(
        deliveries, 7,
        "one row per delivery id, none for an unsigned, forged or malformed one"
    );

    // A second flow for an installation of every repository: held, never verified.
    gate.sim
        .update_installation(7, &json!({ "deleted": true }))?;
    let deleted = json!({ "action": "deleted", "installation": { "id": 7 } });
    assert_eq!(
        gate.webhook("installation", "delivery-3", &deleted, true)
            .await?
            .status,
        202
    );
    let setup = gate
        .to_setup(&alice_cookie)
        .await?
        .replace("installation_id=7", "installation_id=9");
    let callback = gate.to_callback(&setup, &alice_cookie).await?;
    assert_eq!(
        gate.plane("GET", &callback, Some(&alice_cookie))
            .await?
            .location,
        landing("held")
    );
    let held = gate.overview(&alice_cookie).await?;
    let nine = at(&held, &["connections"])
        .as_array()
        .and_then(|all| {
            all.iter()
                .find(|one| at(one, &["installationId"]) == &json!(9))
        })
        .cloned()
        .ok_or("installation 9")?;
    assert_eq!(
        (at(&nine, &["state"]), at(&nine, &["reason"])),
        (&json!("failed"), &json!("all_repositories"))
    );
    drop(alice);
    only_reads_and_token_exchanges(&gate.sim);
    gate.scratch.drop().await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_scan_is_admitted_read_through_the_broker_and_published_only_under_its_authority()
-> Outcome {
    let (gate, _alice, alice_cookie, _bob, bob_cookie) = start().await?;
    let setup = gate.to_setup(&alice_cookie).await?;
    let callback = gate.to_callback(&setup, &alice_cookie).await?;
    assert_eq!(
        gate.plane("GET", &callback, Some(&alice_cookie))
            .await?
            .location,
        landing("connected")
    );
    let overview = gate.overview(&alice_cookie).await?;
    let repositories = at(&overview, &["repositories"])
        .as_array()
        .cloned()
        .unwrap_or_default();
    let alpha = at(repositories.first().ok_or("alpha")?, &["assetId"])
        .as_str()
        .ok_or("an asset id")?
        .to_owned();
    let beta = at(repositories.get(1).ok_or("beta")?, &["assetId"])
        .as_str()
        .ok_or("an asset id")?
        .to_owned();
    let connection_id = at(&first_connection(&overview), &["connectionId"])
        .as_str()
        .ok_or("a connection")?
        .to_owned();
    let request = |asset: &str| json!({ "assetId": asset }).to_string();
    let scans = "/api/code-security/v1/scans";
    let json_type = ("Content-Type", "application/json");

    // Not selected: no admission, and GitHub is not asked.
    let before = gate.sim.requests().len();
    let refused = http(
        gate.plane,
        "POST",
        scans,
        Some(&alice_cookie),
        &[json_type],
        &request(&alpha),
    )
    .await?;
    assert_eq!(
        (refused.status, at(&refused.body, &["code"])),
        (409, &json!("SCAN_NOT_SELECTED"))
    );
    assert_eq!(gate.sim.requests().len(), before);
    assert_eq!(
        gate.plane(
            "POST",
            &format!("/api/assets/v1/repositories/{alpha}/select"),
            Some(&alice_cookie)
        )
        .await?
        .status,
        200
    );
    assert_eq!(
        gate.plane(
            "POST",
            &format!("/api/assets/v1/repositories/{beta}/select"),
            Some(&alice_cookie)
        )
        .await?
        .status,
        200
    );
    // Another tenant cannot ask for it.
    assert_eq!(
        http(
            gate.plane,
            "POST",
            scans,
            Some(&bob_cookie),
            &[json_type],
            &request(&alpha)
        )
        .await?
        .status,
        409
    );

    let admitted = http(
        gate.plane,
        "POST",
        scans,
        Some(&alice_cookie),
        &[json_type, ("Idempotency-Key", "first-request-0001")],
        &request(&alpha),
    )
    .await?;
    assert_eq!(admitted.status, 202, "{:?}", admitted.body);
    let scan_id = at(&admitted.body, &["scanId"])
        .as_str()
        .ok_or("a scan id")?
        .to_owned();
    let commit = at(&admitted.body, &["scan", "commit"])
        .as_str()
        .ok_or("a commit")?
        .to_owned();
    assert!(
        commit.len() == 40 && commit.bytes().all(|b| b.is_ascii_hexdigit()),
        "an immutable commit: {commit}"
    );
    let again = http(
        gate.plane,
        "POST",
        scans,
        Some(&alice_cookie),
        &[json_type],
        &request(&alpha),
    )
    .await?;
    assert_eq!(
        at(&again.body, &["scanId"]),
        &json!(scan_id),
        "one live scan per repository"
    );
    // A retry is the same scan, its key in the header or the body; that key
    // on another repository, or a key not well formed, is refused and starts
    // nothing.
    let retried = http(
        gate.plane,
        "POST",
        scans,
        Some(&alice_cookie),
        &[json_type],
        &json!({ "assetId": alpha, "idempotencyKey": "first-request-0001" }).to_string(),
    )
    .await?;
    assert_eq!(
        (retried.status / 100, at(&retried.body, &["scanId"])),
        (2, &json!(scan_id)),
        "a retry is the same scan"
    );
    for (key, status, code) in [
        ("first-request-0001", 409, "SCAN_KEY_REUSED"),
        ("not a key", 400, "SCAN_REQUEST_INVALID"),
    ] {
        let refused = http(
            gate.plane,
            "POST",
            scans,
            Some(&alice_cookie),
            &[json_type, ("Idempotency-Key", key)],
            &request(&beta),
        )
        .await?;
        assert_eq!(
            (refused.status, at(&refused.body, &["code"])),
            (status, &json!(code)),
            "{key}"
        );
    }
    let listed = gate
        .plane(
            "GET",
            &format!("{scans}?assetId={beta}"),
            Some(&alice_cookie),
        )
        .await?;
    assert_eq!(
        at(&listed.body, &["scans"]),
        &json!([]),
        "nothing was started for the refused keys"
    );
    assert_eq!(
        gate.plane("GET", &format!("{scans}/{scan_id}"), Some(&bob_cookie))
            .await?
            .status,
        404,
        "another tenant cannot read it"
    );

    // The worker: no secret, no work; a wrong lease, no source.
    assert_eq!(
        http(
            gate.plane,
            "POST",
            "/internal/scans/v1/claim",
            None,
            &[],
            "{}"
        )
        .await?
        .status,
        401
    );
    // A worker declaring another engine or ruleset than this broker runs.
    for engine in [
        json!({ "version": "3.0.0", "ruleset": "f".repeat(64) }),
        json!({ "version": "2.9.0", "ruleset": RULESET }),
        json!({ "version": "3.0.0" }),
    ] {
        let refused = gate
            .worker(
                "POST",
                "/internal/scans/v1/claim",
                None,
                &json!({ "worker": "test-worker", "engine": engine }).to_string(),
            )
            .await?;
        assert_eq!(
            (refused.status, at(&refused.body, &["code"])),
            (409, &json!("SCAN_ENGINE_REFUSED")),
            "{engine}"
        );
    }
    let claimed = gate
        .worker("POST", "/internal/scans/v1/claim", None, &claim_body())
        .await?;
    assert_eq!(claimed.status, 200, "{:?}", claimed.body);
    assert_eq!(
        (
            at(&claimed.body, &["scanId"]),
            at(&claimed.body, &["commit"])
        ),
        (&json!(scan_id), &json!(commit))
    );
    // The time every attempt shares: the budget's 600 s from the first
    // attempt's start, what is left of it now.
    let remaining = at(&claimed.body, &["remainingSeconds"])
        .as_u64()
        .ok_or("the time left")?;
    assert!(
        (590..=600).contains(&remaining),
        "a first attempt has its whole budget: {remaining}"
    );
    // And the budget's files and bytes, as every attempt's reads left them.
    assert_eq!(
        (
            at(&claimed.body, &["remainingFiles"]),
            at(&claimed.body, &["remainingBytes"])
        ),
        (&json!(5_000), &json!(64 * 1024 * 1024))
    );
    let lease = at(&claimed.body, &["leaseToken"])
        .as_str()
        .ok_or("a lease")?
        .to_owned();
    assert!(
        !claimed.body.to_string().contains("siminst_"),
        "no provider token reaches the worker"
    );
    let wrong_lease = "x".repeat(43);
    assert_eq!(
        gate.worker(
            "GET",
            &format!("/internal/scans/v1/{scan_id}/tree"),
            Some(&wrong_lease),
            ""
        )
        .await?
        .status,
        409
    );
    let tree = gate
        .worker(
            "GET",
            &format!("/internal/scans/v1/{scan_id}/tree"),
            Some(&lease),
            "",
        )
        .await?;
    assert_eq!(tree.status, 200, "{:?}", tree.body);
    assert!(!tree.body.to_string().contains("siminst_"));
    let entries = at(&tree.body, &["entries"])
        .as_array()
        .cloned()
        .unwrap_or_default();
    assert_eq!(
        entries
            .iter()
            .map(|entry| at(entry, &["path"]).clone())
            .collect::<Vec<_>>(),
        [
            json!("README.md"),
            json!("src/app.js"),
            json!("tools/package.json"),
            json!("tools/requirements.txt")
        ]
    );
    let sha_of = |index: usize| {
        entries
            .get(index)
            .and_then(|entry| at(entry, &["sha"]).as_str())
            .map(str::to_owned)
            .ok_or("a manifest's blob")
    };
    let (declared, pinned) = (sha_of(2)?, sha_of(3)?);
    let blob = at(entries.get(1).ok_or("app.js")?, &["sha"])
        .as_str()
        .ok_or("a blob")?
        .to_owned();
    let read = gate
        .worker(
            "GET",
            &format!("/internal/scans/v1/{scan_id}/blob/{blob}"),
            Some(&lease),
            "",
        )
        .await?;
    assert_eq!(
        at(&read.body, &["text"]),
        &json!("export const answer = 42;\n")
    );
    let readme = at(entries.first().ok_or("README.md")?, &["sha"])
        .as_str()
        .ok_or("a blob")?
        .to_owned();
    let read = gate
        .worker(
            "GET",
            &format!("/internal/scans/v1/{scan_id}/blob/{readme}"),
            Some(&lease),
            "",
        )
        .await?;
    assert_eq!(at(&read.body, &["text"]), &json!("# alpha\n"));

    // Many blobs in one request, under the same checks, answered in the order
    // asked. Only a list of 1 to 100 distinct blob ids is a batch.
    let batch = format!("/internal/scans/v1/{scan_id}/blobs");
    let both = json!({ "shas": [blob, readme] }).to_string();
    let read = gate.worker("POST", &batch, Some(&lease), &both).await?;
    assert_eq!(
        (read.status, &read.body),
        (
            200,
            &json!({ "blobs": [
                { "sha": blob, "text": "export const answer = 42;\n" },
                { "sha": readme, "text": "# alpha\n" }
            ] })
        )
    );
    let many: Vec<String> = (0..101).map(|n| format!("{n:040x}")).collect();
    for body in [
        json!({ "shas": [] }).to_string(),
        json!({ "shas": [blob, blob] }).to_string(),
        json!({ "shas": [blob], "paths": ["src/app.js"] }).to_string(),
        json!({ "shas": ["src/app.js"] }).to_string(),
        json!({ "shas": many }).to_string(),
        json!([blob]).to_string(),
    ] {
        let refused = gate.worker("POST", &batch, Some(&lease), &body).await?;
        assert_eq!(
            (refused.status, at(&refused.body, &["code"])),
            (400, &json!("SCAN_REQUEST_INVALID")),
            "{body}"
        );
    }
    assert_eq!(
        gate.worker("POST", &batch, Some(&wrong_lease), &both)
            .await?
            .status,
        409,
        "a batch is held to its lease"
    );

    // A heartbeat renews with no body, or with the worker's progress: one of
    // four stages and bounded counts. Anything else is refused before it
    // renews anything.
    let heartbeat = format!("/internal/scans/v1/{scan_id}/heartbeat");
    for body in [
        String::new(),
        json!({ "stage": "reading", "done": 2, "total": 2 }).to_string(),
        json!({ "stage": "analysing" }).to_string(),
    ] {
        let beat = gate.worker("POST", &heartbeat, Some(&lease), &body).await?;
        assert_eq!(
            (beat.status, &beat.body),
            (200, &json!({ "go": true })),
            "{body}"
        );
    }
    for body in [
        json!({ "stage": "resolving" }).to_string(),
        json!({ "stage": "reading", "done": 3, "total": 2 }).to_string(),
        json!({ "stage": "reading", "path": "src/app.js" }).to_string(),
    ] {
        let beat = gate.worker("POST", &heartbeat, Some(&lease), &body).await?;
        assert_eq!(
            (beat.status, at(&beat.body, &["code"])),
            (400, &json!("SCAN_PROGRESS_INVALID")),
            "{body}"
        );
    }
    let padded = json!({ "stage": "reading", "pad": "x".repeat(2048) }).to_string();
    assert_eq!(
        gate.worker("POST", &heartbeat, Some(&lease), &padded)
            .await?
            .status,
        413,
        "a heartbeat's body is bounded"
    );
    assert_eq!(
        gate.worker("POST", &heartbeat, Some(&wrong_lease), "")
            .await?
            .status,
        409,
        "and held to its lease"
    );
    // What the heartbeats said is kept with the scan, and shown to its owner:
    // the stage it is at, a new stage without the last one's counts, the
    // attempt of how many, and when it started and was listed.
    let running = gate
        .plane("GET", &format!("{scans}/{scan_id}"), Some(&alice_cookie))
        .await?;
    let field = |key: &str| at(&running.body, &["scan", key]).clone();
    assert_eq!(
        (
            field("state"),
            field("stage"),
            field("progress"),
            field("attempts"),
            field("maxAttempts"),
            field("failedStage"),
            field("retryAt"),
            field("lapsedAt"),
        ),
        (
            json!("running"),
            json!("analysing"),
            Value::Null,
            json!(1),
            json!(3),
            Value::Null,
            Value::Null,
            Value::Null
        )
    );
    for key in [
        "startedAt",
        "listedAt",
        "stageAt",
        "lastProgressAt",
        "observedAt",
    ] {
        assert!(field(key).is_string(), "{key} is recorded");
    }
    let counted = gate
        .worker(
            "POST",
            &heartbeat,
            Some(&lease),
            &json!({ "stage": "scanning", "done": 1, "total": 3 }).to_string(),
        )
        .await?;
    assert_eq!(counted.status, 200);
    let running = gate
        .plane("GET", &format!("{scans}/{scan_id}"), Some(&alice_cookie))
        .await?;
    assert_eq!(
        (
            at(&running.body, &["scan", "stage"]),
            at(&running.body, &["scan", "progress"])
        ),
        (&json!("scanning"), &json!({ "done": 1, "total": 3 }))
    );

    // The component inventory (ADR-114 §1): only a worker's, well formed,
    // naming files released to this attempt, once.
    let components = format!("/internal/scans/v1/{scan_id}/components");
    let express = |path: &str| {
        json!({ "ecosystem": "npm", "name": "express", "version": "4.17.1", "purl": "pkg:npm/express@4.17.1",
            "source": "range", "direct": true, "dev": false, "path": path })
    };
    // PyYAML as requirements.txt declares it; the engine asks PyPI of `pyyaml`.
    let pyyaml = |path: &str| {
        json!({ "ecosystem": "pypi", "name": "PyYAML", "version": "6.0.1", "purl": "pkg:pypi/pyyaml@6.0.1",
            "source": "pin", "direct": true, "dev": false, "path": path })
    };
    let inventory = |path: &str| {
        json!({ "listed": 2, "components": [express(path), pyyaml(path)] }).to_string()
    };
    let posted = |body: String| {
        let (gate, components, lease) = (&gate, components.clone(), lease.clone());
        async move { gate.worker("POST", &components, Some(&lease), &body).await }
    };
    let stranger = http(
        gate.plane,
        "POST",
        &components,
        None,
        &[("X-NV-Lease", lease.as_str())],
        &inventory("src/app.js"),
    )
    .await?;
    assert_eq!(
        stranger.status, 401,
        "only the worker publishes an inventory"
    );
    let odd = json!({ "ecosystem": "hex", "name": "express", "version": "4.17.1", "purl": null,
        "source": "range", "direct": true, "dev": false, "path": "src/app.js" });
    for malformed in [
        json!({ "listed": 1, "components": [odd] }),
        json!({ "listed": 0, "components": [express("src/app.js")] }),
        json!({ "listed": 1, "components": [express("src/app.js")], "extra": true }),
    ] {
        let refused = posted(malformed.to_string()).await?;
        assert_eq!(
            (refused.status, at(&refused.body, &["code"])),
            (400, &json!("SCAN_COMPONENTS_INVALID"))
        );
    }
    let unreleased = posted(inventory("never/given.json")).await?;
    assert_eq!(
        (unreleased.status, at(&unreleased.body, &["reason"])),
        (422, &json!("components_unreleased")),
        "a file the worker was never given is refused"
    );
    let kept = posted(inventory("src/app.js")).await?;
    assert_eq!(
        (kept.status, at(&kept.body, &["kept"])),
        (200, &json!(true)),
        "{:?}",
        kept.body
    );
    let again = posted(inventory("src/app.js")).await?;
    assert_eq!(
        (again.status, at(&again.body, &["reason"])),
        (422, &json!("components_published"))
    );

    // Dependency lookups (ADR-114 §2-§4): asked only with the asset's consent,
    // of the plane's own hosts, charged to the scan, cached with provenance.
    let lookups = format!("/internal/scans/v1/{scan_id}/lookups");
    let ask = |body: Value| {
        let (gate, lookups, lease) = (&gate, lookups.clone(), lease.clone());
        async move {
            gate.worker("POST", &lookups, Some(&lease), &body.to_string())
                .await
        }
    };
    let status = |answer: &Answer| at(&answer.body, &["status"]).clone();
    // A deployment that allows no lookups asks no one, yet answers only the
    // lease that holds the scan, as every other worker route does.
    let unlit = gate.dark_lookup(&scan_id, &lease).await?;
    assert_eq!((unlit.status, status(&unlit)), (200, json!("not_asked")));
    let stale = gate.dark_lookup(&scan_id, &wrong_lease).await?;
    assert_eq!(
        (stale.status, at(&stale.body, &["code"])),
        (409, &json!("SCAN_LEASE_LAPSED")),
        "another lease is refused even where nothing is asked"
    );
    let packages = json!({ "kind": "osv_query", "identifiers": [
        { "ecosystem": "npm", "name": "lodash", "version": "4.17.20" },
        { "ecosystem": "npm", "name": "minimist", "version": "1.2.5" }] });
    let unconsented = ask(packages.clone()).await?;
    assert_eq!(
        (unconsented.status, status(&unconsented)),
        (200, json!("not_asked"))
    );
    let asked_nothing = gate.outbound.lock().map_err(|_| "poisoned")?.is_empty();
    assert!(asked_nothing, "without consent nothing leaves the plane");
    // The owner consents through the plane (ADR-114 §2): only to known
    // sources, only the asset's owner, and the consent is read back.
    let consent_path = format!("/api/code-security/v1/assets/{alpha}/dependencies/consent");
    let give = |cookie: &str, body: &str| {
        let (consent_path, cookie, body) =
            (consent_path.clone(), cookie.to_owned(), body.to_owned());
        async move {
            http(
                gate.plane,
                "POST",
                &consent_path,
                Some(&cookie),
                &[json_type],
                &body,
            )
            .await
        }
    };
    let everything = r#"{"sources":["kev","epss","deps_dev","osv"],"registry":false}"#;
    assert_eq!(
        give(&bob_cookie, everything).await?.status,
        404,
        "another workspace's asset is not found"
    );
    let unnamed = give(&alice_cookie, r#"{"sources":["npm"],"registry":false}"#).await?;
    assert_eq!(
        (unnamed.status, at(&unnamed.body, &["code"])),
        (400, &json!("DEPENDENCY_CONSENT_INVALID"))
    );
    let given = give(&alice_cookie, everything).await?;
    assert_eq!(
        (
            given.status,
            at(&given.body, &["consent", "sources"]),
            at(&given.body, &["consent", "byYou"])
        ),
        (
            201,
            &json!(["osv", "deps_dev", "epss", "kev"]),
            &json!(true)
        ),
        "{:?}",
        given.body
    );
    // A worker's word for a package is none: until the plane has given this
    // attempt the file that states it, nothing is asked (ADR-114 §3).
    let undeclared = |answer: &Answer| {
        assert_eq!(
            (answer.status, at(&answer.body, &["reason"])),
            (422, &json!("lookup_undeclared")),
            "{:?}",
            answer.body
        );
    };
    undeclared(&ask(packages.clone()).await?);
    let asked_nothing = gate.outbound.lock().map_err(|_| "poisoned")?.is_empty();
    assert!(
        asked_nothing,
        "an undeclared package never leaves the plane"
    );
    let read = gate
        .worker(
            "POST",
            &batch,
            Some(&lease),
            &json!({ "shas": [declared] }).to_string(),
        )
        .await?;
    assert_eq!(read.status, 200, "{:?}", read.body);
    let read = gate
        .worker(
            "GET",
            &format!("/internal/scans/v1/{scan_id}/blob/{pinned}"),
            Some(&lease),
            "",
        )
        .await?;
    assert_eq!(at(&read.body, &["text"]), &json!(REQUIREMENTS));
    let first = ask(packages.clone()).await?;
    assert_eq!(
        (
            status(&first),
            at(&first.body, &["fromCache"]),
            at(&first.body, &["sha256"])
        ),
        (
            json!("checked"),
            &json!(false),
            &json!("045f006dc7f3fb12e440351b8f03055a391255084028bdd03ecc993737b70fda")
        ),
        "{:?}",
        first.body
    );
    let cached = ask(packages).await?;
    assert_eq!(
        (
            status(&cached),
            at(&cached.body, &["fromCache"]),
            at(&cached.body, &["body"])
        ),
        (json!("checked"), &json!(true), at(&first.body, &["body"])),
        "a fresh answer is served from the workspace's cache"
    );
    // One no manifest states is left out of the batch: what is asked is the
    // same question as before, and its place answers nothing.
    let evil = json!({ "ecosystem": "npm", "name": "evil", "version": "1.0.0" });
    let lodash = json!({ "ecosystem": "npm", "name": "lodash", "version": "4.17.20" });
    let minimist = json!({ "ecosystem": "npm", "name": "minimist", "version": "1.2.5" });
    let mixed =
        ask(json!({ "kind": "osv_query", "identifiers": [lodash, evil, minimist] })).await?;
    let results = |answer: &Answer| -> Result<Value, Failure> {
        let body = at(&answer.body, &["body"]).as_str().unwrap_or_default();
        Ok(at(&serde_json::from_str(body)?, &["results"]).clone())
    };
    let (whole, partly) = (results(&first)?, results(&mixed)?);
    assert_eq!(
        (at(&mixed.body, &["fromCache"]), &partly),
        (
            &json!(true),
            &json!([whole.pointer("/0"), null, whole.pointer("/1")])
        ),
        "{:?}",
        mixed.body
    );
    // A malformed answer, two results for the one package asked about, gives none.
    let malformed = ask(json!({ "kind": "osv_query", "identifiers": [lodash, evil] })).await?;
    assert_eq!(
        (status(&malformed), at(&malformed.body, &["body"])),
        (json!("checked"), &json!("{}"))
    );
    undeclared(&ask(json!({ "kind": "osv_query", "identifiers": [evil] })).await?);
    undeclared(&ask(json!({ "kind": "licence", "identifiers": [evil] })).await?);
    let record =
        ask(json!({ "kind": "osv_record", "identifiers": ["GHSA-xvch-5gv4-984h"] })).await?;
    assert_eq!(status(&record), json!("checked"));
    let invented =
        ask(json!({ "kind": "osv_record", "identifiers": ["GHSA-aaaa-bbbb-cccc"] })).await?;
    assert_eq!(
        (invented.status, at(&invented.body, &["reason"])),
        (422, &json!("lookup_unnamed")),
        "an advisory id the plane's own answers never named is not asked about"
    );
    let epss = ask(json!({ "kind": "epss", "identifiers": ["CVE-2021-44906"] })).await?;
    assert_eq!(status(&epss), json!("checked"));
    let registry = ask(
        json!({ "kind": "registry", "identifiers": [{ "ecosystem": "npm", "name": "lodash" }] }),
    )
    .await?;
    assert_eq!(
        status(&registry),
        json!("not_asked"),
        "the registries need their own consent"
    );
    let registries = r#"{"sources":["kev","epss","deps_dev","osv"],"registry":true}"#;
    assert_eq!(give(&alice_cookie, registries).await?.status, 201);
    let pypi = ask(
        json!({ "kind": "registry", "identifiers": [{ "ecosystem": "pypi", "name": "pyyaml" }] }),
    )
    .await?;
    assert_eq!(status(&pypi), json!("checked"), "{:?}", pypi.body);
    let kev = ask(json!({ "kind": "kev", "identifiers": [] })).await?;
    assert_eq!(status(&kev), json!("checked"));
    let spent = ask(json!({ "kind": "kev", "identifiers": [] })).await?;
    assert_eq!(
        status(&spent),
        json!("quota_exhausted"),
        "a scan's quota is never refunded"
    );
    let package = |name: &str, version: &str| json!({ "kind": "licence", "identifiers": [{ "ecosystem": "npm", "name": name, "version": version }] });
    let licence = ask(package("lodash", "4.17.20")).await?;
    assert_eq!(status(&licence), json!("checked"));
    let moved = ask(package("moved", "1.0.0")).await?;
    assert_eq!(
        (
            status(&moved),
            at(&moved.body, &["statusCode"]),
            at(&moved.body, &["body"])
        ),
        (json!("unavailable"), &json!(302), &Value::Null)
    );
    let throttled = ask(package("throttled", "1.0.0")).await?;
    assert_eq!(status(&throttled), json!("rate_limited"));
    let missing = ask(package("unheard-of", "1.0.0")).await?;
    assert_eq!(
        (status(&missing), at(&missing.body, &["statusCode"])),
        (json!("unknown"), &json!(404))
    );
    // The owner withdraws the consent while the source is being asked: the
    // worker is told nothing of what it answered, and asks it no more.
    let already = gate.outbound.lock().map_err(|_| "poisoned")?.len();
    let (withheld, withdrawn) = tokio::join!(ask(package("withheld", "1.0.0")), async {
        for _ in 0..50 {
            if gate.outbound.lock().map_err(|_| "poisoned")?.len() > already {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        give(&alice_cookie, r#"{"sources":["osv"],"registry":false}"#).await
    });
    assert_eq!(withdrawn?.status, 201);
    assert_eq!(withheld?.body, json!({ "status": "not_asked" }));
    assert_eq!(
        status(&ask(package("lodash", "4.17.20")).await?),
        json!("not_asked"),
        "nor is a fresh cached answer read after"
    );
    assert_eq!(give(&alice_cookie, registries).await?.status, 201);
    let smuggled = ask(json!({ "kind": "osv_query", "identifiers": [{ "ecosystem": "npm", "name": "a", "version": "1", "url": "https://evil.example/" }] })).await?;
    assert_eq!(
        (smuggled.status, at(&smuggled.body, &["code"])),
        (400, &json!("SCAN_LOOKUP_INVALID"))
    );
    let seen = gate.outbound.lock().map_err(|_| "poisoned")?.clone();
    assert_eq!(
        seen,
        [
            "POST /api.osv.dev/v1/querybatch",
            "POST /api.osv.dev/v1/querybatch",
            "GET /api.osv.dev/v1/vulns/GHSA-xvch-5gv4-984h",
            "GET /api.first.org/data/v1/epss?cve=CVE-2021-44906&limit=1",
            "HEAD /pypi.org/pypi/pyyaml/json",
            "GET /www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
            "GET /api.deps.dev/v3/systems/npm/packages/lodash/versions/4.17.20",
            "GET /api.deps.dev/v3/systems/npm/packages/moved/versions/1.0.0",
            "GET /api.deps.dev/v3/systems/npm/packages/throttled/versions/1.0.0",
            "GET /api.deps.dev/v3/systems/npm/packages/unheard-of/versions/1.0.0",
            "GET /api.deps.dev/v3/systems/npm/packages/withheld/versions/1.0.0",
        ],
        "one request per uncached charge, no credentials, no redirect followed"
    );
    // A lookup cut before its answer was recorded (the route's timeout, the
    // plane stopping) is recorded unavailable, not left asking.
    let slow = json!({ "kind": "licence", "identifiers": [{ "ecosystem": "npm", "name": "slow", "version": "1.0.0" }] });
    let cut = axum::http::Request::post(&lookups)
        .header("x-nv-worker", WORKER_SECRET)
        .header("x-nv-lease", &lease)
        .header("content-type", "application/json")
        .body(axum::body::Body::from(slow.to_string()))?;
    {
        let asked = tower::ServiceExt::oneshot(gate.routes.clone(), cut);
        tokio::pin!(asked);
        // Driven until the plane has asked the source, then dropped.
        for _ in 0..50 {
            if gate.outbound.lock().map_err(|_| "poisoned")?.len() > seen.len() {
                break;
            }
            let answered = tokio::time::timeout(Duration::from_millis(100), &mut asked).await;
            assert!(answered.is_err(), "the slow source answered");
        }
    }
    // A lookup whose answer the store failed to record is recorded
    // unavailable once the route has answered, not left asking.
    let mut owner = gate.scratch.owner().await?;
    sqlx::raw_sql(
        "CREATE FUNCTION nv_test_refuse_answer() RETURNS trigger LANGUAGE plpgsql AS $$
         BEGIN RAISE EXCEPTION 'the store fails this record'; END $$;
         CREATE TRIGGER nv_test_refuse_answer BEFORE UPDATE ON nv_code_scan_lookups FOR EACH ROW
           WHEN (OLD.status = 'asking' AND NEW.status <> 'unavailable') EXECUTE FUNCTION nv_test_refuse_answer();",
    )
    .execute(&mut owner)
    .await?;
    let failed = ask(package("unheard-of", "1.0.0")).await?;
    assert_eq!(failed.status, 503);
    for _ in 0..50 {
        let asking: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM nv_code_scan_lookups WHERE scan_id = $1::uuid AND status = 'asking'",
        )
        .bind(&scan_id)
        .fetch_one(&mut owner)
        .await?;
        if asking == 0 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    sqlx::raw_sql("DROP TRIGGER nv_test_refuse_answer ON nv_code_scan_lookups; DROP FUNCTION nv_test_refuse_answer();")
        .execute(&mut owner)
        .await?;
    let charged: Vec<(String, String, Option<bool>)> = sqlx::query_as(
        "SELECT kind, status, from_cache FROM nv_code_scan_lookups WHERE scan_id = $1::uuid ORDER BY asked_at",
    )
    .bind(&scan_id)
    .fetch_all(&mut owner)
    .await?;
    let kept: Vec<(String, i32)> = sqlx::query_as(
        "SELECT source, http_status FROM nv_dependency_lookup_cache ORDER BY source, http_status",
    )
    .fetch_all(&mut owner)
    .await?;
    // The package no manifest states is a subject of no charge, a malformed
    // answer names nothing, and the audit says what was refused and withheld.
    let (evil, nothing_named, refusals, withheld): (i64, i64, i64, i64) = sqlx::query_as(
        "SELECT count(*) FILTER (WHERE 'npm/evil@1.0.0' = ANY(subjects)),
                count(*) FILTER (WHERE incomplete = subjects AND answered = '{}' AND kind = 'osv_query'),
                (SELECT count(*) FROM nv_asset_audit WHERE job_id = $1::uuid AND reason = 'lookup_undeclared'),
                (SELECT count(*) FROM nv_asset_audit WHERE job_id = $1::uuid AND reason = 'lookup_consent_withdrawn')
           FROM nv_code_scan_lookups WHERE scan_id = $1::uuid",
    )
    .bind(&scan_id)
    .fetch_one(&mut owner)
    .await?;
    assert_eq!((evil, nothing_named, refusals, withheld), (0, 1, 5, 1));
    owner.close().await?;
    let row =
        |kind: &str, status: &str, cache: bool| (kind.to_owned(), status.to_owned(), Some(cache));
    assert_eq!(
        charged,
        [
            row("osv_query", "checked", false),
            row("osv_query", "checked", true),
            row("osv_query", "checked", true),
            row("osv_query", "checked", false),
            row("osv_record", "checked", false),
            row("epss", "checked", false),
            row("registry", "checked", false),
            row("kev", "checked", false),
            row("licence", "checked", false),
            row("licence", "unavailable", false),
            row("licence", "rate_limited", false),
            row("licence", "unknown", false),
            // Withheld, cut and failed to record.
            row("licence", "unavailable", false),
            row("licence", "unavailable", false),
            row("licence", "unavailable", false),
        ]
    );
    let cache = |source: &str, code: i32| (source.to_owned(), code);
    assert_eq!(
        kept,
        [
            cache("deps_dev", 200),
            cache("deps_dev", 404),
            cache("epss", 200),
            cache("kev", 200),
            cache("osv", 200),
            cache("osv", 200),
            cache("osv", 200),
            cache("registry", 200)
        ],
        "only definite answers are kept"
    );

    // A publication from another engine is refused; Uranus 3.0.0's lands.
    let finding = json!({ "findingId": "f1", "ruleId": "js.command-injection", "category": "injection", "severity": "critical", "verdict": "confirmed",
        "title": "Command built from the request", "why": "why", "fix": "fix", "path": "src/app.js", "line": 1 });
    // The days the run applied, and whose: here the defaults, the repository having no audit policy file.
    let coverage = json!({ "filesInTree": 4, "eligible": 4, "read": 4, "unreadable": 0, "skipped": {}, "treeTruncated": false, "complete": true,
        "limits": ["dependency_advisories_not_checked"], "sla": { "critical": 7, "serious": 30, "warning": 90, "source": "default" } });
    let wrong =
        json!({ "engine": { "version": "2.0.0", "ruleset": RULESET }, "findings": [finding], "coverage": coverage })
            .to_string();
    assert_eq!(
        gate.worker(
            "POST",
            &format!("/internal/scans/v1/{scan_id}/publish"),
            Some(&lease),
            &wrong
        )
        .await?
        .status,
        400
    );
    // A clock of more than a year is no clock the repository could set.
    let unset = json!({ "filesInTree": 4, "eligible": 4, "read": 4, "unreadable": 0, "skipped": {}, "treeTruncated": false, "complete": true,
        "limits": ["dependency_advisories_not_checked"], "sla": { "critical": 3, "serious": 14, "warning": 366 } });
    let unset = json!({ "engine": { "version": "3.0.0", "ruleset": RULESET }, "findings": [finding], "coverage": unset })
        .to_string();
    assert_eq!(
        gate.worker(
            "POST",
            &format!("/internal/scans/v1/{scan_id}/publish"),
            Some(&lease),
            &unset
        )
        .await?
        .status,
        400,
        "an SLA outside 1 to 365 days is refused"
    );
    let publication =
        json!({ "engine": { "version": "3.0.0", "ruleset": RULESET }, "findings": [finding], "coverage": coverage })
            .to_string();
    let done = gate
        .worker(
            "POST",
            &format!("/internal/scans/v1/{scan_id}/publish"),
            Some(&lease),
            &publication,
        )
        .await?;
    assert_eq!(done.status, 200, "{:?}", done.body);
    assert_eq!(
        gate.worker(
            "GET",
            &format!("/internal/scans/v1/{scan_id}/tree"),
            Some(&lease),
            ""
        )
        .await?
        .status,
        409,
        "a finished scan's lease reads nothing"
    );
    assert_eq!(
        posted(inventory("src/app.js")).await?.status,
        409,
        "a finished scan's lease publishes no inventory"
    );
    let shown = gate
        .plane("GET", &format!("{scans}/{scan_id}"), Some(&alice_cookie))
        .await?;
    assert_eq!(
        (
            at(&shown.body, &["scan", "state"]),
            at(&shown.body, &["scan", "findingCount"]),
            at(&shown.body, &["scan", "stage"]),
            at(&shown.body, &["scan", "progress"]),
            at(&shown.body, &["scan", "failedStage"]),
        ),
        (
            &json!("succeeded"),
            &json!(1),
            &json!("finished"),
            &Value::Null,
            &Value::Null
        )
    );
    assert_eq!(
        at(&shown.body, &["findings"]).as_array().map(Vec::len),
        Some(1)
    );
    assert_eq!(at(&shown.body, &["coverage", "complete"]), &json!(true));
    // The findings answer carries the repository's clock, and no time to try
    // again for a scan that ended.
    let standing = gate
        .plane("GET", "/api/code-security/v1/findings", Some(&alice_cookie))
        .await?;
    assert_eq!(standing.status, 200, "{:?}", standing.body);
    let assessed = at(&standing.body, &["assets"])
        .as_array()
        .and_then(|assets| {
            assets
                .iter()
                .find(|asset| at(asset, &["latestSucceeded", "scanId"]) == &json!(scan_id))
        })
        .ok_or("the scanned asset is assessed")?;
    assert_eq!(
        at(assessed, &["latestSucceeded", "coverage", "sla"]),
        &json!({ "critical": 7, "serious": 30, "warning": 90, "source": "default" })
    );
    assert_eq!(at(assessed, &["latestScan", "retryAt"]), &json!(null));
    assert_eq!(at(assessed, &["latestScan", "lapsedAt"]), &json!(null));
    // The first page's figures of the same moment: the repository as it is
    // assessed there, its one finding, and a first result that is compared with none.
    let posture = "/api/code-security/v1/posture";
    let figures = gate.plane("GET", posture, Some(&alice_cookie)).await?;
    assert_eq!(figures.status, 200, "{:?}", figures.body);
    assert_eq!(
        at(&figures.body, &["assets"]),
        at(&standing.body, &["assets"])
    );
    let list = |key: &[&str]| at(&figures.body, key).as_array().map(Vec::len);
    assert_eq!((list(&["open"]), list(&["first"])), (Some(1), Some(1)));
    assert_eq!(
        (
            at(&figures.body, &["contract"]),
            at(&figures.body, &["days"]),
            at(&figures.body, &["changes", "first"]),
            at(&figures.body, &["changes", "moved"]),
        ),
        (&json!("nv.posture/1"), &json!(30), &json!(1), &json!([]))
    );
    // Whether anybody looks at what is followed is the deployment's to say.
    let dark = http(gate.dark, "GET", posture, Some(&alice_cookie), &[], "").await?;
    let looks = [&figures, &dark].map(|answer| at(&answer.body, &["looks"]).as_bool());
    assert_eq!(looks, [Some(true), Some(false)]);
    let of_alpha = format!("?assetId={alpha}");
    let twice = format!("{of_alpha}&assetId={alpha}");
    for (asked, status) in [
        ("?days=7", 200),
        ("?days=8", 400),
        ("?day=7", 400),
        (&twice, 400),
    ] {
        let path = format!("{posture}{asked}");
        let answer = gate.plane("GET", &path, Some(&alice_cookie)).await?;
        assert_eq!(answer.status, status, "{asked}");
    }
    assert_eq!(gate.plane("GET", posture, None).await?.status, 401);
    // Of one workspace only so many wait. While what they read is held, one too many is told so, and not when they give up.
    let mut owner = gate.scratch.owner().await?;
    let mut held = owner.begin().await?;
    sqlx::query("LOCK TABLE nv_asset_repositories IN ACCESS EXCLUSIVE MODE")
        .execute(&mut *held)
        .await?;
    let begun = std::time::Instant::now();
    let mut asking = tokio::task::JoinSet::new();
    for _ in 0..5 {
        let (plane, cookie) = (gate.plane, alice_cookie.clone());
        asking.spawn(async move {
            let answer = http(plane, "GET", posture, Some(&cookie), &[], "").await;
            answer.map_or(0, |answer| answer.status)
        });
    }
    let first = asking.join_next().await.ok_or("one of them")??;
    assert_eq!((first, begun.elapsed().as_millis() < 1_500), (503, true));
    held.rollback().await?;
    let rest = asking.join_all().await;
    assert!(rest.contains(&200), "the others have their turn: {rest:?}");
    owner.close().await?;
    // Of one repository only that one is told, and only to its own workspace.
    let of_alpha = format!("{posture}{of_alpha}");
    let one = gate.plane("GET", &of_alpha, Some(&alice_cookie)).await?;
    let told = |answer: &Answer| {
        let assets = at(&answer.body, &["assets"]).as_array().map(Vec::len);
        (
            answer.status,
            at(&answer.body, &["assetId"]).clone(),
            assets,
        )
    };
    assert_eq!(told(&one), (200, json!(alpha), Some(1)));
    let every = told(&figures);
    assert_eq!((every.0, &every.1), (200, &json!(null)));
    assert!(every.2 > Some(1), "the workspace has others: {every:?}");
    let not_his = gate.plane("GET", &of_alpha, Some(&bob_cookie)).await?;
    assert_eq!(
        (not_his.status, at(&not_his.body, &["code"])),
        (404, &json!("ASSET_NOT_FOUND"))
    );
    let his = gate.plane("GET", posture, Some(&bob_cookie)).await?;
    assert_eq!(told(&his), (200, json!(null), Some(0)));
    // How it was: today is the last of the days, and says of what is open what the posture says.
    let trends = "/api/code-security/v1/trends";
    let answer = gate.plane("GET", trends, Some(&alice_cookie)).await?;
    assert_eq!(answer.status, 200, "{:?}", answer.body);
    let of_today = |key: &str| {
        let list = at(&answer.body, &[key]).as_array();
        list.and_then(|list| list.last())
            .cloned()
            .unwrap_or_default()
    };
    assert_eq!(
        (
            at(&answer.body, &["contract"]),
            at(&answer.body, &["zone"]),
            at(&answer.body, &["buckets"]).as_array().map(Vec::len),
        ),
        (&json!("nv.trends/1"), &json!("UTC"), Some(30))
    );
    assert_eq!(of_today("open").pointer("/counts/0/count"), Some(&json!(1)));
    assert_eq!(of_today("changes").pointer("/first"), Some(&json!(1)));
    let of_alpha = format!("?assetId={alpha}");
    let both = format!("{of_alpha}&connectionId={alpha}");
    for (asked, status) in [
        ("?zone=Europe%2FParis", 200),
        ("?from=2025-10-01&to=2025-10-31&zone=Europe/Paris", 200),
        (&of_alpha, 200),
        ("?from=2025-10-01", 400),
        ("?from=2025-01-01&to=2025-10-31", 400),
        ("?from=2099-01-01&to=2099-01-02", 400),
        ("?zone=Europe/Atlantis", 400),
        ("?days=7", 400),
        (&both, 400),
    ] {
        let path = format!("{trends}{asked}");
        let answer = gate.plane("GET", &path, Some(&alice_cookie)).await?;
        let code = at(&answer.body, &["code"]).as_str().unwrap_or_default();
        let expected = if status == 400 {
            "TRENDS_REQUEST_INVALID"
        } else {
            ""
        };
        assert_eq!((answer.status, code), (status, expected), "{asked}");
    }
    assert_eq!(gate.plane("GET", trends, None).await?.status, 401);
    let not_his = gate
        .plane("GET", &format!("{trends}{of_alpha}"), Some(&bob_cookie))
        .await?;
    let nobodys = format!("{trends}?assetId=01234567-89ab-4cde-8f01-23456789abcd");
    let nobodys = gate.plane("GET", &nobodys, Some(&bob_cookie)).await?;
    for refused in [not_his, nobodys] {
        assert_eq!(
            (refused.status, at(&refused.body, &["code"])),
            (404, &json!("ASSET_NOT_FOUND"))
        );
    }
    // The activity by day counts the records that a page of it gives, narrowed to the same.
    let activity = "/api/assets/v1/activity";
    for asked in [
        "",
        "&source=you",
        "&decision=record&source=service",
        &format!("&assetId={alpha}"),
        "&q=alpha",
    ] {
        let page = format!("{activity}?limit=200{asked}");
        let page = gate.plane("GET", &page, Some(&alice_cookie)).await?;
        let listed = at(&page.body, &["events"]).as_array().map(Vec::len);
        assert_eq!(
            (page.status, at(&page.body, &["truncated"])),
            (200, &json!(false)),
            "{asked}"
        );
        let days = format!("{activity}/days?zone=UTC{asked}");
        let days = gate.plane("GET", &days, Some(&alice_cookie)).await?;
        assert_eq!(at(&days.body, &["contract"]), &json!("nv.activity-days/1"));
        let counts = at(&days.body, &["counts"]).as_array().ok_or("counts")?;
        let of = |day: &Value, key: &str| day.get(key).and_then(Value::as_u64).unwrap_or(0);
        let counted: u64 = counts
            .iter()
            .flat_map(|day| ["allow", "deny", "record"].map(|key| of(day, key)))
            .sum();
        assert_eq!(usize::try_from(counted).ok(), listed, "{asked}");
        assert!(counted > 0, "{asked}");
    }
    for asked in [
        "?source=nobody",
        "?q=a",
        "/days?from=2025-10-01",
        "/days?zone=CET",
        "/days?limit=5",
    ] {
        let answer = gate
            .plane("GET", &format!("{activity}{asked}"), Some(&alice_cookie))
            .await?;
        assert_eq!(
            (answer.status, at(&answer.body, &["code"])),
            (400, &json!("ACTIVITY_REQUEST_INVALID")),
            "{asked}"
        );
    }
    // The finding followed from its own record, and nothing of it for anybody else.
    let found = at(&standing.body, &["tracked"]).as_array();
    let found = found.and_then(|rows| rows.first()).ok_or("the finding")?;
    let finding = at(found, &["findingId"]).as_str().ok_or("its id")?;
    let investigation = "/api/code-security/v1/investigation";
    let of_finding = format!("{investigation}?assetId={alpha}&findingId={finding}");
    let followed = gate.plane("GET", &of_finding, Some(&alice_cookie)).await?;
    assert_eq!(followed.status, 200, "{:?}", followed.body);
    let root = format!("finding:{alpha}/{finding}");
    assert_eq!(
        (
            at(&followed.body, &["schema"]),
            at(&followed.body, &["root"])
        ),
        (&json!("nv.investigation/1"), &json!(root))
    );
    // An earlier result of it, by the id that Assurance has it by. The plane's own round makes it, and none runs here.
    let store = &gate.assets.store;
    store
        .review(&alpha, "7f3a0000-0000-4000-8000-0000000000c1")
        .await
        .map_err(|error| format!("{error:?}"))?;
    let assured = format!("/api/code-security/v1/assets/{alpha}/assurance");
    let assured = gate.plane("GET", &assured, Some(&alice_cookie)).await?;
    let claim = assured.body.pointer("/assets/0/claims/0/claimId");
    let claim = claim.and_then(Value::as_str).ok_or("an earlier result")?;
    let of_claim = format!("{investigation}?assetId={alpha}&claimId={claim}");
    let followed = gate.plane("GET", &of_claim, Some(&alice_cookie)).await?;
    assert_eq!(
        (followed.status, at(&followed.body, &["root"])),
        (200, &json!(format!("claim:{claim}")))
    );
    let nowhere = format!("{investigation}?advisory=GHSA-none-none-none");
    let guess = "76543210-89ab-4cde-8f01-23456789abcd";
    let guess = format!("{investigation}?assetId={alpha}&claimId={guess}");
    let alone = format!("{investigation}?claimId={claim}");
    let [hers, his] = [&alice_cookie, &bob_cookie].map(|cookie| Some(cookie.as_str()));
    for (asked, cookie, status) in [
        (investigation, hers, 400),
        (&alone, hers, 400),
        (&nowhere, hers, 404),
        (&guess, hers, 404),
        (&of_finding, his, 404),
        (&of_claim, his, 404),
        (&guess, his, 404),
        (&of_finding, None, 401),
        (&of_claim, None, 401),
    ] {
        let answer = gate.plane("GET", asked, cookie).await?;
        assert_eq!(answer.status, status, "{asked}");
    }
    // The broker's own count beside the worker's claim: every file released,
    // nothing withheld or unanswered, and the first two files' bytes twice:
    // read one at a time, then again in one batch, each read charged, each file once.
    let bytes = [68, PACKAGE_JSON.len(), REQUIREMENTS.len()]
        .iter()
        .sum::<usize>();
    assert_eq!(
        at(&shown.body, &["coverage", "broker"]),
        &json!({
            "filesListed": 4, "entriesNotFollowed": 0, "filesReserved": 4, "filesReleased": 4, "filesWithheld": 0,
            "filesNotText": 0, "filesUnavailable": 0, "filesUnanswered": 0, "bytesReserved": bytes, "bytesReleased": bytes,
            "findingsWithoutReleasedText": 0, "treeTruncated": false, "rulesetDigest": RULESET
        })
    );
    // The asset's dependencies, from what the store holds (ADR-114 §4, §6):
    // the inventory of the succeeded scan, express never asked about, PyYAML
    // checked by its registry under its canonical name, and every question
    // the worker asked with its provenance.
    let dependencies = format!("/api/code-security/v1/assets/{alpha}/dependencies");
    let read = gate
        .plane("GET", &dependencies, Some(&alice_cookie))
        .await?;
    let first = |value: &Value, list: &str| {
        value
            .get(list)
            .and_then(|items| items.get(0))
            .cloned()
            .unwrap_or(Value::Null)
    };
    let express_read = first(&read.body, "components");
    assert_eq!(
        (
            read.status,
            at(&read.body, &["scan", "scanId"]),
            at(&read.body, &["scan", "commitSha"]),
            at(&read.body, &["scan", "coverageComplete"]),
            at(&read.body, &["consent", "sources"]),
            at(&express_read, &["name"]),
            at(&express_read, &["advisory", "status"]),
            at(&read.body, &["coverage"]),
        ),
        (
            200,
            &json!(scan_id),
            &json!(commit),
            &json!(true),
            &json!(["osv", "deps_dev", "epss", "kev"]),
            &json!("express"),
            &json!("not_asked"),
            &json!({ "not_asked": 2 }),
        ),
        "{:?}",
        read.body
    );
    // PyPI was asked of `pyyaml`; the inventory keeps `PyYAML`: one subject.
    let pyyaml_read = at(&read.body, &["components"])
        .get(1)
        .cloned()
        .unwrap_or(Value::Null);
    assert_eq!(
        (
            at(&pyyaml_read, &["name"]),
            at(&pyyaml_read, &["registry", "status"])
        ),
        (&json!("PyYAML"), &json!("checked")),
        "{pyyaml_read:?}"
    );
    assert_eq!(
        at(&read.body, &["lookups"]).as_array().map(Vec::len),
        Some(charged.len()),
        "every question asked, with its provenance"
    );
    assert_eq!(
        gate.plane("GET", &dependencies, Some(&bob_cookie))
            .await?
            .status,
        404
    );
    let sbom = gate
        .plane("GET", &format!("{dependencies}/sbom"), Some(&alice_cookie))
        .await?;
    assert_eq!(
        (
            sbom.status,
            at(&sbom.body, &["bomFormat"]),
            at(&sbom.body, &["specVersion"]),
            at(&sbom.body, &["serialNumber"]),
            at(&sbom.body, &["metadata", "component", "version"]),
            at(&first(&sbom.body, "components"), &["purl"]),
            at(&first(&sbom.body, "compositions"), &["aggregate"]),
            at(&first(&sbom.body, "dependencies"), &["ref"]),
            at(&sbom.body, &["vulnerabilities"]),
        ),
        (
            200,
            &json!("CycloneDX"),
            &json!("1.7"),
            &json!(format!("urn:uuid:{scan_id}")),
            &json!(commit),
            &json!("pkg:npm/express"),
            &json!("unknown"),
            &json!("asset"),
            &json!([]),
        ),
        "{:?}",
        sbom.body
    );
    // The repository's relationships (ADR-116): one bounded document of what
    // the store holds for this asset, read under its owner's scope alone.
    let relationships = format!("/api/code-security/v1/assets/{alpha}/relationships");
    let document = gate
        .plane("GET", &relationships, Some(&alice_cookie))
        .await?;
    assert_eq!(
        (
            document.status,
            at(&document.body, &["schema"]),
            at(&document.body, &["view"]),
            at(&document.body, &["assetId"]),
        ),
        (
            200,
            &json!("nv.relationships/1"),
            &json!("code_security"),
            &json!(alpha)
        ),
        "{:?}",
        document.body
    );
    let names_scan = at(&document.body, &["nodes"])
        .as_array()
        .is_some_and(|nodes| {
            nodes
                .iter()
                .any(|node| at(node, &["id"]) == &json!(format!("scan:{scan_id}")))
        });
    assert!(
        names_scan,
        "the document names the scan: {:?}",
        document.body
    );
    let bases: Vec<&Value> = at(&document.body, &["edges"])
        .as_array()
        .map_or_else(Vec::new, |edges| {
            edges.iter().map(|edge| at(edge, &["basis"])).collect()
        });
    assert!(
        bases
            .iter()
            .all(|basis| ["observed", "verified", "inferred"]
                .map(Value::from)
                .contains(basis)),
        "every edge says its basis: {bases:?}"
    );
    for (cookie, path, status, code) in [
        (None, relationships.clone(), 401, "ACCOUNT_SIGNED_OUT"),
        (
            Some(bob_cookie.as_str()),
            relationships.clone(),
            404,
            "ASSET_NOT_FOUND",
        ),
        (
            Some(alice_cookie.as_str()),
            "/api/code-security/v1/assets/NOT-AN-ASSET/relationships".to_owned(),
            404,
            "ASSET_NOT_FOUND",
        ),
    ] {
        let refused = gate.plane("GET", &path, cookie).await?;
        assert_eq!(
            (refused.status, at(&refused.body, &["code"])),
            (status, &json!(code)),
            "{path}: {:?}",
            refused.body
        );
    }
    // What changed in the tree (D1a): one succeeded scan is not a change.
    // Against an earlier scan of another commit whose listing lacks the last
    // path, holds another blob at the first and one path more, each differs.
    let changes = format!("/api/code-security/v1/assets/{alpha}/changes");
    let alone = gate.plane("GET", &changes, Some(&alice_cookie)).await?;
    assert_eq!(
        (
            alone.status,
            at(&alone.body, &["status"]),
            at(&alone.body, &["reason"]),
            at(&alone.body, &["to", "scanId"]),
            at(&alone.body, &["changes"]),
        ),
        (
            200,
            &json!("unknown"),
            &json!("fewer_than_two_scans"),
            &json!(scan_id),
            &Value::Null
        ),
        "{:?}",
        alone.body
    );
    let earlier = "00000000-0000-4000-8000-0000000000e1";
    let mut owner = gate.scratch.owner().await?;
    let (first_blob, last_path): (String, String) = sqlx::query_as(
        "SELECT min(path) FILTER (WHERE kind = 'blob'), max(path) FROM nv_code_scan_files WHERE scan_id = $1::uuid",
    )
    .bind(&scan_id)
    .fetch_one(&mut owner)
    .await?;
    sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
        "INSERT INTO nv_code_scans
         SELECT (jsonb_populate_record(NULL::nv_code_scans, to_jsonb(s) || jsonb_build_object(
                   'scan_id', '{earlier}', 'idempotency_key', 'earlier-scan-0001', 'commit_sha', repeat('3', 40),
                   'finished_at', s.finished_at - interval '1 minute'))).*
           FROM nv_code_scans s WHERE scan_id = '{scan_id}';
         INSERT INTO nv_code_scan_files(scan_id, workspace_id, path, kind, blob_sha, size)
         SELECT '{earlier}'::uuid, workspace_id, path, kind,
                CASE WHEN path = '{first_blob}' THEN repeat('0', 40) ELSE blob_sha END, size
           FROM nv_code_scan_files WHERE scan_id = '{scan_id}' AND path <> '{last_path}'
         UNION ALL
         SELECT '{earlier}'::uuid, workspace_id, 'gone/removed.txt', 'blob', repeat('e', 40), 1
           FROM nv_code_scans WHERE scan_id = '{scan_id}';"
    )))
    .execute(&mut owner)
    .await?;
    let compared = gate.plane("GET", &changes, Some(&alice_cookie)).await?;
    assert_eq!(
        (
            compared.status,
            at(&compared.body, &["status"]),
            at(&compared.body, &["from", "scanId"]),
            at(&compared.body, &["to", "commitSha"]),
            at(&compared.body, &["changes", "added"]),
            at(&compared.body, &["changes", "removed"]),
            at(&compared.body, &["changes", "modified"]),
        ),
        (
            200,
            &json!("compared"),
            &json!(earlier),
            &json!(commit),
            &json!({ "count": 1, "workflows": 0, "credentialNames": 0, "paths": [last_path] }),
            &json!({ "count": 1, "workflows": 0, "credentialNames": 0, "paths": ["gone/removed.txt"] }),
            &json!({ "count": 1, "workflows": 0, "credentialNames": 0, "paths": [first_blob] }),
        ),
        "{:?}",
        compared.body
    );
    // From the scan named, which is the same one here; the latest itself, one
    // of no repository and a name that is no scan's are all unknown.
    let same = gate
        .plane(
            "GET",
            &format!("{changes}?from={earlier}"),
            Some(&alice_cookie),
        )
        .await?;
    assert_eq!((same.status, &same.body), (200, &compared.body));
    for named in [
        scan_id.as_str(),
        "00000000-0000-4000-8000-0000000000e9",
        "",
        "%27%20OR%201",
    ] {
        let refused = gate
            .plane(
                "GET",
                &format!("{changes}?from={named}"),
                Some(&alice_cookie),
            )
            .await?;
        assert_eq!(refused.status, 404, "{named}");
    }
    let (stranger, malformed) = (
        gate.plane("GET", &changes, Some(&bob_cookie)).await?,
        gate.plane(
            "GET",
            "/api/code-security/v1/assets/NOT-AN-ASSET/changes",
            Some(&alice_cookie),
        )
        .await?,
    );
    assert_eq!((stranger.status, malformed.status), (404, 404));
    // The earlier scan was this test's own: the rest reads the asset as it was.
    sqlx::query("DELETE FROM nv_code_scans WHERE scan_id = $1::uuid")
        .bind(earlier)
        .execute(&mut owner)
        .await?;
    let withdrawn = http(
        gate.plane,
        "DELETE",
        &consent_path,
        Some(&alice_cookie),
        &[],
        "",
    )
    .await?;
    assert_eq!(
        (
            withdrawn.status,
            at(&withdrawn.body, &["consent", "sources"]),
            at(&withdrawn.body, &["consent", "registry"])
        ),
        (200, &json!([]), &json!(false))
    );
    let listed = gate
        .plane(
            "GET",
            &format!("{scans}?assetId={alpha}"),
            Some(&alice_cookie),
        )
        .await?;
    assert_eq!(
        at(&listed.body, &["scans"]).as_array().map(Vec::len),
        Some(1)
    );

    // Cancelled while queued: it ends without a worker.
    let queued = http(
        gate.plane,
        "POST",
        scans,
        Some(&alice_cookie),
        &[json_type],
        &request(&beta),
    )
    .await?;
    let queued_id = at(&queued.body, &["scanId"])
        .as_str()
        .ok_or("a scan id")?
        .to_owned();
    let cancelled = gate
        .plane(
            "POST",
            &format!("{scans}/{queued_id}/cancel"),
            Some(&alice_cookie),
        )
        .await?;
    assert_eq!(at(&cancelled.body, &["state"]), &json!("cancelled"));
    assert_eq!(
        gate.worker("POST", "/internal/scans/v1/claim", None, &claim_body())
            .await?
            .status,
        204,
        "nothing left to claim"
    );

    // The activity, a page at a time: each page older than the cursor the
    // one before gave, every event once, and only what a filter asks for.
    // A query out of shape is refused, not read past.
    let everything = gate
        .plane("GET", "/api/assets/v1/activity", Some(&alice_cookie))
        .await?;
    let all_ids = at(&everything.body, &["events"])
        .as_array()
        .ok_or("events")?
        .iter()
        .map(|event| at(event, &["eventId"]).clone())
        .collect::<Vec<_>>();
    assert!(all_ids.len() > 3, "a few events to page through");
    let mut paged = Vec::new();
    let mut before: Option<String> = None;
    loop {
        let path = before.as_ref().map_or_else(
            || "/api/assets/v1/activity?limit=2".to_owned(),
            |cursor| format!("/api/assets/v1/activity?limit=2&before={cursor}"),
        );
        let page = gate.plane("GET", &path, Some(&alice_cookie)).await?;
        assert_eq!(page.status, 200, "{:?}", page.body);
        let events = at(&page.body, &["events"]).as_array().ok_or("events")?;
        assert!(events.len() <= 2);
        paged.extend(events.iter().map(|event| at(event, &["eventId"]).clone()));
        match at(&page.body, &["nextCursor"]).as_str() {
            Some(cursor) => before = Some(cursor.to_owned()),
            None => break,
        }
    }
    assert_eq!(paged, all_ids, "the pages, in order, are every event once");
    let scan_only = gate
        .plane(
            "GET",
            &format!("/api/assets/v1/activity?scanId={scan_id}&stage=scan"),
            Some(&alice_cookie),
        )
        .await?;
    let steps = at(&scan_only.body, &["events"])
        .as_array()
        .ok_or("events")?;
    assert_ne!(steps.len(), 0, "the scan has steps of its own");
    assert!(
        steps
            .iter()
            .all(|event| at(event, &["scanId"]) == &json!(scan_id)
                && at(event, &["stage"]) == &json!("scan")
                && at(event, &["scanStage"]).is_string())
    );
    // Followed instead: from the first, the oldest first, and then from where
    // each answer says; a published result says its commit and what it changed.
    let start = "0_00000000-0000-0000-0000-000000000000";
    let followed = gate
        .plane(
            "GET",
            &format!("/api/assets/v1/activity?after={start}"),
            Some(&alice_cookie),
        )
        .await?;
    assert_eq!(followed.status, 200, "{:?}", followed.body);
    let forward = at(&followed.body, &["events"]).as_array().ok_or("events")?;
    assert_eq!(
        forward
            .iter()
            .rev()
            .map(|event| at(event, &["eventId"]).clone())
            .collect::<Vec<_>>(),
        all_ids,
        "the same events, the other way round"
    );
    let published = forward
        .iter()
        .find(|event| at(event, &["reason"]) == &json!("published"))
        .ok_or("a published result")?;
    assert_eq!(at(published, &["change", "since"]), &json!(null));
    assert!(
        at(published, &["change", "findings"]).is_u64() && at(published, &["commit"]).is_string()
    );
    for cursor in [
        at(&followed.body, &["cursor"]),
        at(&everything.body, &["liveCursor"]),
    ] {
        let cursor = cursor.as_str().ok_or("where to go on from")?;
        let next = gate
            .plane(
                "GET",
                &format!("/api/assets/v1/activity?after={cursor}"),
                Some(&alice_cookie),
            )
            .await?;
        assert_eq!(next.status, 200, "{:?}", next.body);
        assert!(
            at(&next.body, &["events"])
                .as_array()
                .is_some_and(|events| events
                    .iter()
                    .all(|event| all_ids.contains(at(event, &["eventId"])))),
            "nothing but the youngest again"
        );
    }
    for query in [
        "after=yesterday",
        "after=0_00000000-0000-0000-0000-000000000000&limit=2",
        "limit=0",
        "limit=201",
        "limit=two",
        "before=yesterday",
        "decision=maybe",
        "stage=Scan",
        "assetId=alpha",
        "limit=2&limit=3",
        "page=2",
    ] {
        let refused = gate
            .plane(
                "GET",
                &format!("/api/assets/v1/activity?{query}"),
                Some(&alice_cookie),
            )
            .await?;
        assert_eq!(
            (refused.status, at(&refused.body, &["code"])),
            (400, &json!("ACTIVITY_REQUEST_INVALID")),
            "{query}"
        );
    }

    // A scan whose connection ends mid-way is fenced: no more source, no publication.
    let second = http(
        gate.plane,
        "POST",
        scans,
        Some(&alice_cookie),
        &[json_type],
        &request(&alpha),
    )
    .await?;
    let second_id = at(&second.body, &["scanId"])
        .as_str()
        .ok_or("a scan id")?
        .to_owned();
    let claimed = gate
        .worker("POST", "/internal/scans/v1/claim", None, &claim_body())
        .await?;
    let lease = at(&claimed.body, &["leaseToken"])
        .as_str()
        .ok_or("a lease")?
        .to_owned();
    assert_eq!(
        gate.worker(
            "GET",
            &format!("/internal/scans/v1/{second_id}/tree"),
            Some(&lease),
            ""
        )
        .await?
        .status,
        200
    );
    assert_eq!(
        gate.plane(
            "POST",
            &format!("/api/assets/v1/connections/{connection_id}/disconnect"),
            Some(&alice_cookie)
        )
        .await?
        .status,
        200
    );
    let stopped = gate
        .worker(
            "GET",
            &format!("/internal/scans/v1/{second_id}/tree"),
            Some(&lease),
            "",
        )
        .await?;
    assert_eq!(
        (stopped.status, at(&stopped.body, &["code"])),
        (409, &json!("SCAN_STOPPED"))
    );
    assert_eq!(
        gate.worker(
            "POST",
            &format!("/internal/scans/v1/{second_id}/publish"),
            Some(&lease),
            &publication
        )
        .await?
        .status,
        409
    );
    let fenced_lookup = gate.dark_lookup(&second_id, &lease).await?;
    assert_eq!(
        (fenced_lookup.status, at(&fenced_lookup.body, &["code"])),
        (409, &json!("SCAN_LEASE_LAPSED")),
        "a fenced scan's lease asks nothing, lookups allowed or not"
    );
    let fenced = gate
        .plane("GET", &format!("{scans}/{second_id}"), Some(&alice_cookie))
        .await?;
    assert_eq!(
        (
            at(&fenced.body, &["scan", "state"]),
            at(&fenced.body, &["scan", "reason"])
        ),
        (&json!("fenced"), &json!("revoked"))
    );
    assert_eq!(
        at(&fenced.body, &["findings"]).as_array().map(Vec::len),
        Some(0),
        "nothing published under a revoked authority"
    );
    only_reads_and_token_exchanges(&gate.sim);
    gate.scratch.drop().await
}

/// Every request the provider answered is a read, or one of the two token
/// exchanges: nothing this plane does writes to GitHub.
fn only_reads_and_token_exchanges(sim: &Sim) {
    for logged in sim.requests() {
        let installation_token = logged
            .path
            .strip_prefix("/app/installations/")
            .and_then(|rest| rest.strip_suffix("/access_tokens"))
            .is_some_and(|id| !id.is_empty() && id.bytes().all(|b| b.is_ascii_digit()));
        let exchange = logged.method == "POST"
            && (logged.path == "/login/oauth/access_token" || installation_token);
        assert!(
            logged.method == "GET" || exchange,
            "a provider write: {} {}",
            logged.method,
            logged.path
        );
    }
}

/// The rows a denial must leave as they were, whole: scans, grants,
/// connections, repositories, findings and decisions, and the count of
/// recorded (not denied) audit events.
async fn snapshot(gate: &Gate) -> Result<String, Failure> {
    let mut owner = gate.scratch.owner().await?;
    let rows: String = sqlx::query_scalar(
        "SELECT concat_ws(' | ',
            (SELECT string_agg(t::text, ',' ORDER BY t::text) FROM nv_code_scans t),
            (SELECT string_agg(t::text, ',' ORDER BY t::text) FROM nv_asset_grants t),
            (SELECT string_agg(t::text, ',' ORDER BY t::text) FROM nv_asset_connections t),
            (SELECT string_agg(t::text, ',' ORDER BY t::text) FROM nv_asset_repositories t),
            (SELECT string_agg(t::text, ',' ORDER BY t::text) FROM nv_code_scan_findings t),
            (SELECT string_agg(t::text, ',' ORDER BY t::text) FROM nv_code_finding_decisions t),
            (SELECT count(*)::text FROM nv_asset_audit WHERE decision = 'record'))",
    )
    .fetch_one(&mut owner)
    .await?;
    owner.close().await?;
    Ok(rows)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn another_tenant_and_a_lapsed_session_change_nothing_and_a_deselect_stops_a_scan() -> Outcome
{
    let (gate, _alice, alice_cookie, bob, bob_cookie) = start().await?;
    let setup = gate.to_setup(&alice_cookie).await?;
    let callback = gate.to_callback(&setup, &alice_cookie).await?;
    assert_eq!(
        gate.plane("GET", &callback, Some(&alice_cookie))
            .await?
            .location,
        landing("connected")
    );
    let overview = gate.overview(&alice_cookie).await?;
    let alpha = at(
        at(&overview, &["repositories"])
            .as_array()
            .and_then(|all| all.first())
            .ok_or("alpha")?,
        &["assetId"],
    )
    .as_str()
    .ok_or("an asset id")?
    .to_owned();
    let select = format!("/api/assets/v1/repositories/{alpha}/select");
    let deselect = format!("/api/assets/v1/repositories/{alpha}/deselect");
    assert_eq!(
        gate.plane("POST", &select, Some(&alice_cookie))
            .await?
            .status,
        200
    );

    // Alice's scan, read and published with one finding.
    let scans = "/api/code-security/v1/scans";
    let json_type = ("Content-Type", "application/json");
    let ask = json!({ "assetId": alpha }).to_string();
    let admitted = http(
        gate.plane,
        "POST",
        scans,
        Some(&alice_cookie),
        &[json_type],
        &ask,
    )
    .await?;
    assert_eq!(admitted.status, 202, "{:?}", admitted.body);
    let scan_id = at(&admitted.body, &["scanId"])
        .as_str()
        .ok_or("a scan id")?
        .to_owned();
    let claimed = gate
        .worker("POST", "/internal/scans/v1/claim", None, &claim_body())
        .await?;
    let lease = at(&claimed.body, &["leaseToken"])
        .as_str()
        .ok_or("a lease")?
        .to_owned();
    let tree = gate
        .worker(
            "GET",
            &format!("/internal/scans/v1/{scan_id}/tree"),
            Some(&lease),
            "",
        )
        .await?;
    let app = at(&tree.body, &["entries"])
        .as_array()
        .and_then(|entries| entries.get(1))
        .map(|entry| at(entry, &["sha"]).clone())
        .and_then(|sha| sha.as_str().map(str::to_owned))
        .ok_or("src/app.js")?;
    assert_eq!(
        gate.worker(
            "GET",
            &format!("/internal/scans/v1/{scan_id}/blob/{app}"),
            Some(&lease),
            ""
        )
        .await?
        .status,
        200
    );
    let finding = json!({ "findingId": "f1", "ruleId": "js.command-injection", "category": "injection", "severity": "critical", "verdict": "confirmed",
        "title": "Command built from the request", "why": "why", "fix": "fix", "path": "src/app.js", "line": 1 });
    let coverage = json!({ "filesInTree": 4, "eligible": 2, "read": 1, "unreadable": 0, "skipped": {}, "treeTruncated": false, "complete": false,
        "limits": ["dependency_advisories_not_checked"], "sla": { "critical": 3, "serious": 14, "warning": 60 } });
    let publication =
        json!({ "engine": { "version": "3.0.0", "ruleset": RULESET }, "findings": [finding], "coverage": coverage })
            .to_string();
    let published = gate
        .worker(
            "POST",
            &format!("/internal/scans/v1/{scan_id}/publish"),
            Some(&lease),
            &publication,
        )
        .await?;
    assert_eq!(published.status, 200, "{:?}", published.body);
    let listed = gate
        .plane(
            "GET",
            &format!("/api/code-security/v1/findings?assetId={alpha}"),
            Some(&alice_cookie),
        )
        .await?;
    assert_eq!(listed.status, 200, "{:?}", listed.body);
    let finding_id = at(&listed.body, &["tracked"])
        .as_array()
        .and_then(|all| all.first())
        .map(|one| at(one, &["findingId"]).clone())
        .and_then(|id| id.as_str().map(str::to_owned))
        .ok_or_else(|| format!("a finding id in {}", listed.body))?;
    let decisions = format!("/api/code-security/v1/assets/{alpha}/findings/{finding_id}/decisions");
    assert_eq!(
        gate.plane("GET", &decisions, Some(&alice_cookie))
            .await?
            .status,
        200,
        "the owner reads the decisions Bob is refused"
    );

    // Bob, signed in to his own workspace, names Alice's ids: each is unknown
    // to him, reads show nothing of hers, and nothing changes anywhere.
    let rows = snapshot(&gate).await?;
    let asked = gate.sim.requests().len();
    let decision = json!({ "disposition": "false_positive", "reason": "not mine", "idempotencyKey": "bob-decision-0001" }).to_string();
    let cancel = format!("{scans}/{scan_id}/cancel");
    let findings = format!("/api/code-security/v1/findings?assetId={alpha}");
    let read_scan = format!("{scans}/{scan_id}");
    let attempts: [(&'static str, &str, &str); 6] = [
        ("POST", &deselect, ""),
        ("POST", &cancel, ""),
        ("GET", &decisions, ""),
        ("POST", &decisions, &decision),
        ("GET", &findings, ""),
        ("GET", &read_scan, ""),
    ];
    let nobody = "00000000-0000-4000-8000-000000000000";
    for (index, (method, target, body)) in attempts.into_iter().enumerate() {
        let answer = http(
            gate.plane,
            method,
            target,
            Some(&bob_cookie),
            &[json_type],
            body,
        )
        .await?;
        if answer.status == 200 {
            // A read within Bob's own workspace: about Alice's ids he reads
            // what he reads about ids that never existed, and it is empty.
            let elsewhere = target.replace(&alpha, nobody).replace(&scan_id, nobody);
            let nowhere = http(
                gate.plane,
                method,
                &elsewhere,
                Some(&bob_cookie),
                &[json_type],
                body,
            )
            .await?;
            assert_eq!(
                (method, answer.status, &answer.body),
                ("GET", nowhere.status, &nowhere.body),
                "attempt {index}"
            );
            assert!(
                answer.body.as_object().is_some_and(|fields| fields
                    .values()
                    .all(|v| v.as_array().is_none_or(Vec::is_empty))),
                "attempt {index} lists nothing: {}",
                answer.body
            );
        } else {
            assert!(
                matches!(answer.status, 404 | 409),
                "attempt {index}: {} {:?}",
                answer.status,
                answer.body
            );
        }
        let text = answer.body.to_string();
        for hers in [alpha.as_str(), scan_id.as_str(), "octo-owner", "src/app.js"] {
            assert!(!text.contains(hers), "attempt {index} shows {hers}: {text}");
        }
    }

    // Bob's sessions that lapsed: one past its verification, one past its end.
    let (reverify, ended) = (value_of(None), value_of(None));
    let mut owner = gate.scratch.owner().await?;
    session(
        &mut owner,
        &bob,
        &reverify,
        &new_lineage(),
        Some("-1 minute"),
        "12 hours",
    )
    .await?;
    session(
        &mut owner,
        &bob,
        &ended,
        &new_lineage(),
        Some("-2 minutes"),
        "-1 minute",
    )
    .await?;
    owner.close().await?;
    for (cookie, code) in [
        (&reverify, "ACCOUNT_REVERIFY"),
        (&ended, "ACCOUNT_SIGNED_OUT"),
    ] {
        let selecting = http(gate.plane, "POST", &select, Some(cookie), &[], "").await?;
        let scanning = http(gate.plane, "POST", scans, Some(cookie), &[json_type], &ask).await?;
        for answer in [selecting, scanning] {
            assert_eq!(
                (answer.status, at(&answer.body, &["code"])),
                (401, &json!(code)),
                "{:?}",
                answer.body
            );
        }
    }
    assert_eq!(snapshot(&gate).await?, rows, "no denial changed a row");
    assert_eq!(gate.sim.requests().len(), asked, "no denial asked GitHub");

    // Alice deselects mid-scan: the scan reads no more and publishes nothing.
    let second = http(
        gate.plane,
        "POST",
        scans,
        Some(&alice_cookie),
        &[json_type],
        &ask,
    )
    .await?;
    assert_eq!(second.status, 202, "{:?}", second.body);
    let second_id = at(&second.body, &["scanId"])
        .as_str()
        .ok_or("a scan id")?
        .to_owned();
    let claimed = gate
        .worker("POST", "/internal/scans/v1/claim", None, &claim_body())
        .await?;
    let lease = at(&claimed.body, &["leaseToken"])
        .as_str()
        .ok_or("a lease")?
        .to_owned();
    let tree = format!("/internal/scans/v1/{second_id}/tree");
    assert_eq!(
        gate.worker("GET", &tree, Some(&lease), "").await?.status,
        200
    );
    assert_eq!(
        gate.plane("POST", &deselect, Some(&alice_cookie))
            .await?
            .status,
        200
    );
    let asked = gate.sim.requests().len();
    let stopped = gate.worker("GET", &tree, Some(&lease), "").await?;
    assert_eq!(
        (stopped.status, at(&stopped.body, &["code"])),
        (409, &json!("SCAN_STOPPED"))
    );
    let refused = gate
        .worker(
            "POST",
            &format!("/internal/scans/v1/{second_id}/publish"),
            Some(&lease),
            &publication,
        )
        .await?;
    assert_eq!(refused.status, 409, "{:?}", refused.body);
    assert_eq!(
        gate.sim.requests().len(),
        asked,
        "a stopped scan asks GitHub nothing"
    );
    let fenced = gate
        .plane("GET", &format!("{scans}/{second_id}"), Some(&alice_cookie))
        .await?;
    assert_eq!(
        at(&fenced.body, &["scan", "state"]),
        &json!("fenced"),
        "{:?}",
        fenced.body
    );
    assert_eq!(
        at(&fenced.body, &["findings"]).as_array().map(Vec::len),
        Some(0),
        "nothing published after the deselection"
    );
    only_reads_and_token_exchanges(&gate.sim);
    gate.scratch.drop().await
}

/// GitHub's events land whenever they like. One that lands while GitHub is
/// asked about a connection costs a request another question, not a refusal
/// blamed on the proof; one that takes a repository away is recorded with the
/// repository it took; a check it asked for that GitHub did not answer is said.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_event_is_read_with_what_it_did_and_never_costs_a_request_its_answer() -> Outcome {
    const INSTALLATION: &str = "/app/installations/7";
    let (gate, _alice, cookie, _bob, _bob_cookie) = start().await?;
    let setup = gate.to_setup(&cookie).await?;
    let callback = gate.to_callback(&setup, &cookie).await?;
    assert_eq!(
        gate.plane("GET", &callback, Some(&cookie)).await?.location,
        landing("connected")
    );
    let overview = gate.overview(&cookie).await?;
    let repositories = at(&overview, &["repositories"]).as_array().cloned();
    let mut chosen = Vec::new();
    for name in ["octo-owner/alpha", "octo-owner/beta"] {
        let asset = repositories
            .iter()
            .flatten()
            .find(|one| at(one, &["fullName"]) == &json!(name))
            .and_then(|one| at(one, &["assetId"]).as_str())
            .ok_or("a repository")?
            .to_owned();
        let select = format!("/api/assets/v1/repositories/{asset}/select");
        assert_eq!(
            gate.plane("POST", &select, Some(&cookie)).await?.status,
            200
        );
        chosen.push(asset);
    }
    let [alpha, beta] = <[String; 2]>::try_from(chosen).map_err(|_| "two repositories")?;
    let age_the_proof = || async {
        let mut owner = gate.scratch.owner().await?;
        for stale in [
            "UPDATE nv_asset_connections SET verified_at = now() - interval '2 days'",
            "UPDATE nv_asset_grants SET proof_verified_at = now() - interval '2 days'",
        ] {
            sqlx::query(stale).execute(&mut owner).await?;
        }
        owner.close().await?;
        Ok::<_, Failure>(())
    };
    let ask = json!({ "assetId": alpha }).to_string();
    let request = |key: &'static str| {
        let (gate, cookie, ask) = (&gate, &cookie, &ask);
        async move {
            let headers = [
                ("Content-Type", "application/json"),
                ("Idempotency-Key", key),
            ];
            let scans = "/api/code-security/v1/scans";
            http(gate.plane, "POST", scans, Some(cookie), &headers, ask).await
        }
    };
    // How often GitHub was asked about the installation itself, answered or still being answered.
    let asked = || {
        gate.sim
            .requests()
            .iter()
            .filter(|one| one.method == "GET" && one.path == INSTALLATION)
            .count()
    };
    // An event that changes nothing here but the connection's revision, sent while GitHub is asked for the `n`th time.
    let noted = json!({ "action": "noted", "installation": { "id": 7 } });
    let event_while_asked = |n: usize, delivery: String| {
        let (gate, noted, asked) = (&gate, &noted, &asked);
        async move {
            while asked() < n {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            gate.webhook("installation", &delivery, noted, true).await
        }
    };
    // The records of one stage, newest first: decision, reason, repository.
    let records = |stage: &'static str| {
        let (gate, cookie) = (&gate, &cookie);
        async move {
            let answer = gate
                .plane(
                    "GET",
                    &format!("/api/assets/v1/activity?stage={stage}"),
                    Some(cookie),
                )
                .await?;
            let rows = at(&answer.body, &["events"])
                .as_array()
                .ok_or("the activity")?
                .iter()
                .map(|one| {
                    json!([
                        at(one, &["decision"]),
                        at(one, &["reason"]),
                        at(one, &["fullName"])
                    ])
                })
                .collect::<Vec<_>>();
            Ok::<_, Failure>(rows)
        }
    };

    // One event while the stale proof is verified again: GitHub is asked again, and the scan is admitted.
    age_the_proof().await?;
    let before = asked();
    gate.sim.set_fault(
        INSTALLATION,
        Fault::Delay(Duration::from_millis(400)),
        2, // the installation, then its token
    );
    let (admitted, event) = tokio::join!(
        request("request-one-event"),
        event_while_asked(before.saturating_add(1), "delivery-noted".to_owned())
    );
    let admitted = admitted?;
    assert_eq!(event?.status, 202);
    assert_eq!(admitted.status, 202, "{:?}", admitted.body);
    assert_eq!(asked(), before.saturating_add(2), "asked once more");

    // An event at every question: refused for what happened, never as a stale proof, and the same request may be asked again.
    age_the_proof().await?;
    let before = asked();
    gate.sim
        .set_fault(INSTALLATION, Fault::Delay(Duration::from_millis(400)), 6);
    let (refused, events) = tokio::join!(request("request-moving"), async {
        for n in 1..=3 {
            let event =
                event_while_asked(before.saturating_add(n), format!("delivery-moving-{n}")).await?;
            assert_eq!(event.status, 202);
        }
        Ok::<_, Failure>(())
    });
    events?;
    let refused = refused?;
    assert_eq!(
        (refused.status, at(&refused.body, &["code"])),
        (409, &json!("ASSET_CHANGED"))
    );
    assert_eq!(
        records("admission").await?.first(),
        Some(&json!(["deny", "connection_changed", "octo-owner/alpha"]))
    );
    let again = request("request-moving").await?;
    assert_eq!(again.status, 202, "{:?}", again.body);

    // GitHub no longer grants beta, and says only that something was added: the check that follows ends beta, by name.
    gate.sim
        .update_installation(7, &json!({ "repositories": [101] }))?;
    let added = json!({ "action": "added", "installation": { "id": 7 }, "repositories_added": [{ "id": 999 }] });
    let event = "installation_repositories";
    assert_eq!(
        gate.webhook(event, "delivery-added", &added, true)
            .await?
            .status,
        202
    );
    assert_eq!(
        records("verify").await?.get(..2),
        Some(
            [
                json!(["allow", "verified", null]),
                json!(["record", "provider_removed", "octo-owner/beta"])
            ]
            .as_slice()
        )
    );
    // A removal names what it took; delivered again it is not applied, and replayed under another id it finds nothing left to take.
    let removed = json!({ "action": "removed", "installation": { "id": 7 }, "repositories_removed": [{ "id": 101 }] });
    for delivery in ["delivery-removed", "delivery-removed", "delivery-replayed"] {
        assert_eq!(
            gate.webhook(event, delivery, &removed, true).await?.status,
            202
        );
    }
    let taken = records("webhook").await?;
    let named = taken
        .iter()
        .filter(|one| at(one, &["1"]).is_null() && one.get(2).is_some_and(Value::is_string))
        .collect::<Vec<_>>();
    assert_eq!(
        named,
        [&json!(["record", "provider_removed", "octo-owner/alpha"])]
    );
    // A check GitHub did not answer is on the record: the event is not sent again.
    gate.sim.set_fault(INSTALLATION, Fault::Status(503), 1);
    assert_eq!(
        gate.webhook(event, "delivery-unanswered", &added, true)
            .await?
            .status,
        202
    );
    assert_eq!(
        records("verify").await?.first(),
        Some(&json!(["deny", "provider_unavailable", null]))
    );
    drop(beta);
    only_reads_and_token_exchanges(&gate.sim);
    gate.scratch.drop().await
}

/// Whether the branch moved is asked by the owner, answered once a minute and
/// kept with its time; it queues nothing, and only a selected repository of
/// the caller's own workspace is asked about.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_branch_that_moved_is_told_when_its_owner_asks() -> Outcome {
    let (gate, _alice, cookie, _bob, bob_cookie) = start().await?;
    let setup = gate.to_setup(&cookie).await?;
    let callback = gate.to_callback(&setup, &cookie).await?;
    assert_eq!(
        gate.plane("GET", &callback, Some(&cookie)).await?.location,
        landing("connected")
    );
    let overview = gate.overview(&cookie).await?;
    let asset = at(&overview, &["repositories"])
        .as_array()
        .into_iter()
        .flatten()
        .find(|one| at(one, &["fullName"]) == "octo-owner/alpha")
        .and_then(|one| at(one, &["assetId"]).as_str())
        .ok_or("alpha")?
        .to_owned();
    let path = format!("/api/code-security/v1/assets/{asset}/head");
    let commits = || {
        gate.sim
            .requests()
            .iter()
            .filter(|one| one.path.contains("/commits/"))
            .count()
    };
    let unselected = gate.plane("POST", &path, Some(&cookie)).await?;
    assert_eq!(
        (unselected.status, at(&unselected.body, &["code"])),
        (409, &json!("SCAN_NOT_SELECTED"))
    );
    let select = format!("/api/assets/v1/repositories/{asset}/select");
    assert_eq!(
        gate.plane("POST", &select, Some(&cookie)).await?.status,
        200
    );
    let stranger = gate.plane("POST", &path, Some(&bob_cookie)).await?;
    assert_eq!(
        (stranger.status, at(&stranger.body, &["code"])),
        (409, &json!("SCAN_NOT_SELECTED")),
        "another workspace's repository is one this caller has not selected"
    );
    assert_eq!(
        gate.plane("POST", &path, None).await?.status,
        401,
        "no session"
    );
    assert_eq!(commits(), 0, "nothing was asked of GitHub yet");

    let asked = gate.plane("POST", &path, Some(&cookie)).await?;
    assert_eq!(asked.status, 200);
    let before = at(&asked.body, &["head", "sha"]).clone();
    assert_eq!(at(&asked.body, &["head", "branch"]), &json!("main"));
    gate.sim.update_repository(
        101,
        &json!({ "files": [{ "path": "moved.js", "content": "1\n" }] }),
    )?;
    let again = gate.plane("POST", &path, Some(&cookie)).await?;
    assert_eq!(
        (at(&again.body, &["head", "sha"]), commits()),
        (&before, 1),
        "an answer under a minute old is given again"
    );
    let mut owner = gate.scratch.owner().await?;
    sqlx::query("UPDATE nv_asset_repositories SET head_checked_at = head_checked_at - interval '2 minutes' WHERE head_sha IS NOT NULL")
        .execute(&mut owner)
        .await?;
    let moved = gate.plane("POST", &path, Some(&cookie)).await?;
    assert_ne!(at(&moved.body, &["head", "sha"]), &before);
    assert_eq!(commits(), 2);
    // Every page reads the answer kept, with the time it was asked.
    let findings = gate
        .plane("GET", "/api/code-security/v1/findings", Some(&cookie))
        .await?;
    let kept = at(&findings.body, &["assets"])
        .as_array()
        .and_then(|all| all.first())
        .map(|one| at(one, &["head"]).clone());
    assert_eq!(kept.as_ref(), Some(at(&moved.body, &["head"])));
    // GitHub not answering leaves what was kept, and says so.
    sqlx::query("UPDATE nv_asset_repositories SET head_checked_at = head_checked_at - interval '2 minutes' WHERE head_sha IS NOT NULL")
        .execute(&mut owner)
        .await?;
    gate.sim
        .set_fault("/repos/octo-owner/alpha/commits/", Fault::Status(503), 5);
    assert_eq!(gate.plane("POST", &path, Some(&cookie)).await?.status, 502);
    let still: Option<String> =
        sqlx::query_scalar("SELECT head_sha FROM nv_asset_repositories WHERE asset_id = $1::uuid")
            .bind(&asset)
            .fetch_one(&mut owner)
            .await?;
    assert_eq!(still.as_deref(), at(&moved.body, &["head", "sha"]).as_str());
    let scans: i64 = sqlx::query_scalar("SELECT count(*) FROM nv_code_scans")
        .fetch_one(&mut owner)
        .await?;
    assert_eq!(scans, 0, "nothing is scanned because of it");
    owner.close().await?;
    only_reads_and_token_exchanges(&gate.sim);
    gate.scratch.drop().await
}

/// The whole of it, as GitHub, an owner and a worker meet it (NX-7, ADR-123):
/// a repository is followed only once its owner asks; a signed push that comes
/// twice brings one scan, of the commit the branch is at; a scan under way
/// goes on reading the commit it was queued for while the branch moves; what no
/// push told is found, a new name and another default branch among it; and an
/// access that ends, by its owner or at GitHub without a word, ends all of it.
#[allow(clippy::too_many_lines)] // one repository's story, in the order it happens
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_followed_repository_is_scanned_when_it_changes_and_only_while_it_may() -> Outcome {
    let (gate, _alice, cookie, _bob, bob_cookie) = start().await?;
    let setup = gate.to_setup(&cookie).await?;
    let callback = gate.to_callback(&setup, &cookie).await?;
    gate.plane("GET", &callback, Some(&cookie)).await?;
    let overview = gate.overview(&cookie).await?;
    let asset = at(&overview, &["repositories"])
        .as_array()
        .into_iter()
        .flatten()
        .find(|one| at(one, &["fullName"]) == "octo-owner/alpha")
        .and_then(|one| at(one, &["assetId"]).as_str())
        .ok_or("alpha")?
        .to_owned();
    let watch = format!("/api/code-security/v1/assets/{asset}/watch");
    let follow = async |cookie: Option<&str>, body: &Value| -> Result<Answer, Failure> {
        let json = [("Content-Type", "application/json")];
        http(gate.plane, "POST", &watch, cookie, &json, &body.to_string()).await
    };
    let pushes = json!({ "onPush": true, "every": null });
    let select = format!("/api/assets/v1/repositories/{asset}/select");
    let selected = async || -> Outcome {
        let answer = gate.plane("POST", &select, Some(&cookie)).await?;
        assert_eq!(answer.status, 200, "{:?}", answer.body);
        let answer = follow(Some(&cookie), &pushes).await?;
        assert_eq!(answer.status, 200, "{:?}", answer.body);
        Ok(())
    };
    // What the page says of it: its state, what the last look came to, and how many failed.
    let said = async || -> Result<(String, String, i64), Failure> {
        let answer = gate
            .plane("GET", "/api/code-security/v1/watches", Some(&cookie))
            .await?;
        let one = at(&answer.body, &["watches"])
            .as_array()
            .and_then(|all| all.first())
            .cloned()
            .ok_or("a watch")?;
        let text = |key: &str| at(&one, &[key]).as_str().unwrap_or("-").to_owned();
        let ended = text("endedReason");
        Ok((
            if ended == "-" { text("state") } else { ended },
            text("lastOutcome"),
            at(&one, &["failures"]).as_i64().ok_or("failures")?,
        ))
    };
    // A turn of the plane's own loop, its waits over.
    let turn = async || -> Result<usize, Failure> {
        let mut owner = gate.scratch.owner().await?;
        for passed in [
            "UPDATE nv_asset_watches SET next_look_at = now() - interval '1 second', not_before = now() - interval '1 second' WHERE ended_at IS NULL",
            "UPDATE nv_code_scans SET requested_at = requested_at - interval '10 minutes' WHERE finished_at IS NOT NULL",
        ] {
            sqlx::query(passed).execute(&mut owner).await?;
        }
        owner.close().await?;
        Ok(nv_control_plane::repo_watch::turn(&gate.assets).await)
    };
    let push = |before: &str, after: &str| {
        json!({
            "ref": "refs/heads/main", "before": before, "after": after, "installation": { "id": 7 },
            "repository": { "id": 101, "full_name": "octo-owner/alpha", "pushed_at": 1_766_534_400 }
        })
    };
    let latest = async || -> Result<Value, Failure> {
        let scans = format!("/api/code-security/v1/scans?assetId={asset}");
        let answer = gate.plane("GET", &scans, Some(&cookie)).await?;
        at(&answer.body, &["scans"])
            .as_array()
            .and_then(|all| all.first())
            .cloned()
            .ok_or_else(|| "a scan".into())
    };
    let claimed = async || -> Result<(String, String), Failure> {
        let answer = gate
            .worker("POST", "/internal/scans/v1/claim", None, &claim_body())
            .await?;
        assert_eq!(answer.status, 200, "{:?}", answer.body);
        let text = |key: &str| at(&answer.body, &[key]).as_str().map(str::to_owned);
        Ok((
            text("scanId").ok_or("a scan")?,
            text("leaseToken").ok_or("a lease")?,
        ))
    };
    let tree = async |scan: &str, lease: &str| -> Result<Answer, Failure> {
        let path = format!("/internal/scans/v1/{scan}/tree");
        gate.worker("GET", &path, Some(lease), "").await
    };

    // Nobody is followed who did not ask, and only a selected repository of one's own is.
    assert_eq!(turn().await?, 0);
    for (who, body, status, code) in [
        (None, &pushes, 401, "ACCOUNT_SIGNED_OUT"),
        (Some(&cookie), &pushes, 409, "WATCH_NOT_SELECTED"),
        (Some(&bob_cookie), &pushes, 409, "WATCH_NOT_SELECTED"),
        (
            Some(&cookie),
            &json!({ "onPush": false, "every": null }),
            400,
            "WATCH_INVALID",
        ),
        (
            Some(&cookie),
            &json!({ "paused": false }),
            409,
            "WATCH_NOT_ON",
        ),
    ] {
        let answer = follow(who.map(String::as_str), body).await?;
        assert_eq!(
            (answer.status, at(&answer.body, &["code"])),
            (status, &json!(code))
        );
    }
    selected().await?;
    assert_eq!(said().await?, ("active".to_owned(), "-".to_owned(), 0));
    // Paused, it is not looked at, and its approval keeps its dates.
    let dates = async || -> Result<Value, Failure> {
        let answer = gate
            .plane("GET", "/api/code-security/v1/watches", Some(&cookie))
            .await?;
        assert_eq!(at(&answer.body, &["looks"]), &json!(true));
        let one = at(&answer.body, &["watches"])
            .get(0)
            .cloned()
            .ok_or("a watch")?;
        Ok(json!([
            at(&one, &["approvedAt"]),
            at(&one, &["expiresAt"]),
            at(&one, &["state"])
        ]))
    };
    let approved = dates().await?;
    for (paused, looks) in [(true, 0), (true, 0), (false, 1)] {
        let answer = follow(Some(&cookie), &json!({ "paused": paused })).await?;
        assert_eq!(answer.status, 200, "{:?}", answer.body);
        if looks == 0 {
            assert_eq!(turn().await?, 0);
        }
    }
    assert_eq!(dates().await?, approved);

    // The first look: the branch has not been read, and nobody pushed.
    assert_eq!(turn().await?, 1);
    let first = latest().await?;
    assert_eq!(at(&first, &["trigger"]), &json!("catch_up"));
    let before = at(&first, &["commit"])
        .as_str()
        .ok_or("a commit")?
        .to_owned();

    // It is claimed; the branch moves on; it reads what it was queued for.
    // A tag of the branch's name stays where the branch was, and leads nothing astray.
    let (scan, lease) = claimed().await?;
    gate.sim.update_repository(
        101,
        &json!({ "tag": "main", "files": [{ "path": "moved.js", "content": "1\n" }] }),
    )?;
    let after = "b".repeat(40);
    let changed = push(&before, &after);
    for (delivery, signed, status) in [
        ("push-1", false, 401),
        ("push-1", true, 202),
        ("push-1", true, 202),
        ("push-2", true, 202),
    ] {
        let answer = gate.webhook("push", delivery, &changed, signed).await?;
        assert_eq!(answer.status, status, "{delivery}");
    }
    let listed = tree(&scan, &lease).await?;
    let paths: Vec<&str> = at(&listed.body, &["entries"])
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|entry| at(entry, &["path"]).as_str())
        .collect();
    assert!(
        paths.contains(&"src/app.js") && !paths.contains(&"moved.js"),
        "{paths:?}"
    );
    assert_eq!(turn().await?, 0, "one scan of a repository at a time");
    let published = gate
        .worker(
            "POST",
            &format!("/internal/scans/v1/{scan}/publish"),
            Some(&lease),
            &json!({
                "engine": { "version": "3.0.0", "ruleset": RULESET }, "findings": [],
                "coverage": { "filesInTree": 4, "eligible": 2, "read": 0, "unreadable": 0, "skipped": {}, "treeTruncated": false,
                              "complete": false, "limits": [] }
            })
            .to_string(),
        )
        .await?;
    assert_eq!(published.status, 200, "{:?}", published.body);

    // The push is one event, and brings one scan: of where the branch is, and
    // not of the commit the delivery named.
    assert_eq!(turn().await?, 1);
    let second = latest().await?;
    assert_eq!(at(&second, &["trigger"]), &json!("push"));
    let now = at(&second, &["commit"])
        .as_str()
        .ok_or("a commit")?
        .to_owned();
    assert!(now != before && now != after, "{now}");
    let events = gate.plane("GET", &watch, Some(&cookie)).await?;
    let events = at(&events.body, &["events"]).as_array().cloned();
    let [event] = events.as_deref().unwrap_or_default() else {
        return Err(format!("one event: {events:?}").into());
    };
    for (key, value) in [
        ("source", json!("delivery")),
        ("before", json!(before)),
        ("after", json!(after)),
        ("occurredAt", json!("2025-12-24T00:00:00Z")),
        ("state", json!("settled")),
        ("outcome", json!("scan_queued")),
        ("scanId", at(&second, &["scanId"]).clone()),
    ] {
        assert_eq!(at(event, &[key]), &value, "{key}");
    }
    let strangers = gate.plane("GET", &watch, Some(&bob_cookie)).await?;
    assert_eq!(
        (strangers.status, at(&strangers.body, &["code"])),
        (404, &json!("ASSET_NOT_FOUND"))
    );

    // Its owner deselects it while a worker reads: no step of that scan is let
    // through, nothing more is looked at, and a push is no reason to.
    let (scan, lease) = claimed().await?;
    let deselect = format!("/api/assets/v1/repositories/{asset}/deselect");
    let answer = gate.plane("POST", &deselect, Some(&cookie)).await?;
    assert_eq!(answer.status, 200);
    assert_eq!(tree(&scan, &lease).await?.status, 409);
    assert_eq!(at(&latest().await?, &["state"]), &json!("fenced"));
    assert_eq!(said().await?.0, "access_ended");
    let answer = gate
        .webhook("push", "push-3", &push(&after, &before), true)
        .await?;
    assert_eq!((answer.status, turn().await?), (202, 0));

    // Selected and followed again. GitHub does not answer; then it does, and the
    // repository has another name and another default branch, of which nothing told.
    selected().await?;
    gate.sim
        .set_fault("/repos/octo-owner/alpha", Fault::Status(503), 1);
    assert_eq!(turn().await?, 1);
    let failed = ("active".to_owned(), "provider_unavailable".to_owned(), 1);
    assert_eq!(said().await?, failed);
    // A branch that GitHub says is not there: the installation is read again
    // for the first look that finds it so, and not for each that follows.
    let lists = || {
        gate.sim
            .requests()
            .iter()
            .filter(|one| one.path == "/installation/repositories")
            .count()
    };
    let listed = lists();
    gate.sim
        .set_fault("/repos/octo-owner/alpha/commits/", Fault::Status(404), 4);
    for failures in 2..=4 {
        assert_eq!(turn().await?, 1);
        assert_eq!(said().await?.2, failures);
    }
    assert_eq!(lists(), listed + 1);
    let mut owner = gate.scratch.owner().await?;
    sqlx::query("UPDATE nv_asset_watches SET verified_at = verified_at - interval '1 day'")
        .execute(&mut owner)
        .await?;
    owner.close().await?;
    gate.sim.update_repository(
        101,
        &json!({ "full_name": "octo-owner/alpha-two", "default_branch": "trunk",
                 "files": [{ "path": "third.js", "content": "3\n" }] }),
    )?;
    assert_eq!(turn().await?, 1);
    let third = latest().await?;
    assert_eq!(
        (at(&third, &["trigger"]), at(&third, &["fullName"])),
        (&json!("catch_up"), &json!("octo-owner/alpha-two"))
    );
    assert_eq!(said().await?.2, 0);
    let (scan, lease) = claimed().await?;
    assert_eq!(tree(&scan, &lease).await?.status, 200);
    let ended = gate
        .worker(
            "POST",
            &format!("/internal/scans/v1/{scan}/end"),
            Some(&lease),
            r#"{"reason":"worker_failed"}"#,
        )
        .await?;
    assert_eq!(ended.status, 200);

    // The account takes the repository from the app, and that word is lost too:
    // the next look finds it, ends the authority, and queues nothing.
    gate.sim
        .update_installation(7, &json!({ "repositories": [102] }))?;
    let mut owner = gate.scratch.owner().await?;
    let count = "SELECT count(*) FROM nv_code_scans";
    let queued: i64 = sqlx::query_scalar(count).fetch_one(&mut owner).await?;
    assert_eq!(turn().await?, 1);
    assert_eq!(said().await?.0, "access_ended");
    let since: i64 = sqlx::query_scalar(count).fetch_one(&mut owner).await?;
    assert_eq!(since, queued);
    owner.close().await?;
    only_reads_and_token_exchanges(&gate.sim);
    gate.scratch.drop().await
}

/// An app that is suspended or uninstalled, and no event tells: the next look
/// notices, and holds back what stood on it. However many repositories are
/// followed and however often they are looked at, that is written down once,
/// and GitHub is asked about the installation once a day for each; and what is
/// given back is found again.
#[allow(clippy::too_many_lines)] // one installation's story, in the order it happens
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_look_notices_an_installation_that_is_suspended_or_gone() -> Outcome {
    let (gate, _alice, cookie, _bob, _bob_cookie) = start().await?;
    let setup = gate.to_setup(&cookie).await?;
    let callback = gate.to_callback(&setup, &cookie).await?;
    gate.plane("GET", &callback, Some(&cookie)).await?;
    let overview = gate.overview(&cookie).await?;
    let followed: Vec<String> = at(&overview, &["repositories"])
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|one| at(one, &["assetId"]).as_str().map(str::to_owned))
        .collect();
    assert_eq!(followed.len(), 2, "{overview}");
    for asset in &followed {
        let select = format!("/api/assets/v1/repositories/{asset}/select");
        let answer = gate.plane("POST", &select, Some(&cookie)).await?;
        assert_eq!(answer.status, 200, "{:?}", answer.body);
        let watch = format!("/api/code-security/v1/assets/{asset}/watch");
        let json = [("Content-Type", "application/json")];
        let body = r#"{"onPush":true,"every":null}"#;
        let answer = http(gate.plane, "POST", &watch, Some(&cookie), &json, body).await?;
        assert_eq!(answer.status, 200, "{:?}", answer.body);
    }
    // Each is looked at once more, its waits over; what the look found, in words.
    let looks = async |days: i32| -> Result<String, Failure> {
        let mut owner = gate.scratch.owner().await?;
        sqlx::query(
            "UPDATE nv_asset_watches SET next_look_at = now() - interval '1 second', not_before = now(), verified_at = verified_at - $1::int4 * interval '1 day'",
        )
        .bind(days)
        .execute(&mut owner)
        .await?;
        for _ in &followed {
            assert_eq!(nv_control_plane::repo_watch::turn(&gate.assets).await, 1);
        }
        let found = sqlx::query_scalar(
            "SELECT (SELECT state || ' ' || reason FROM nv_asset_connections)
                    || ', told ' || (SELECT count(*) FROM nv_asset_audit a WHERE a.stage = 'verify' AND a.decision = 'deny')
                    || ', proofs ' || (SELECT count(*) FROM nv_asset_proofs)
                    || ', scans ' || (SELECT count(*) FROM nv_code_scans WHERE state = 'queued')",
        )
        .fetch_one(&mut owner)
        .await?;
        owner.close().await?;
        Ok(found)
    };
    let asked = || {
        gate.sim
            .requests()
            .iter()
            .filter(|one| one.path == "/app/installations/7")
            .count()
    };

    gate.sim
        .update_installation(7, &json!({ "suspended": true }))?;
    let before = asked();
    let suspended = "failed installation_suspended, told 1, proofs 2, scans 0";
    for (days, more) in [(0, 2), (0, 2), (1, 4)] {
        assert_eq!(looks(days).await?, suspended);
        assert_eq!(asked(), before + more);
    }
    gate.sim
        .update_installation(7, &json!({ "suspended": false }))?;
    assert_eq!(
        looks(1).await?,
        "verified verified, told 1, proofs 3, scans 2"
    );

    // Uninstalled: GitHub knows no such installation.
    let mut owner = gate.scratch.owner().await?;
    sqlx::query(
        "UPDATE nv_code_scans SET state = 'failed', reason = 'worker_failed', stage = 'finished', finished_at = now(), requested_at = requested_at - interval '10 minutes'",
    )
    .execute(&mut owner)
    .await?;
    owner.close().await?;
    gate.sim
        .update_installation(7, &json!({ "deleted": true }))?;
    let before = asked();
    let gone = "stale installation_unreachable, told 2, proofs 3, scans 0";
    for more in [2, 2] {
        assert_eq!(looks(0).await?, gone);
        assert_eq!(asked(), before + more);
    }
    let answer = gate
        .plane("GET", "/api/code-security/v1/watches", Some(&cookie))
        .await?;
    for one in at(&answer.body, &["watches"])
        .as_array()
        .into_iter()
        .flatten()
    {
        assert_eq!(
            (at(one, &["state"]), at(one, &["failures"])),
            (&json!("active"), &json!(2)),
            "its owner is told that nothing gets through"
        );
    }
    only_reads_and_token_exchanges(&gate.sim);
    gate.scratch.drop().await
}

/// A scan's credentials are named under a key lent for its asset alone
/// (ADR-120). The master is in no answer; another asset is lent another key,
/// the same asset the same one again; and what is published of credentials
/// names this plane's key, its files and its lines, or nothing is kept.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_scans_credentials_are_named_under_its_assets_own_key() -> Outcome {
    let (gate, _alice, cookie, _bob, _bob_cookie) = start().await?;
    let setup = gate.to_setup(&cookie).await?;
    let callback = gate.to_callback(&setup, &cookie).await?;
    gate.plane("GET", &callback, Some(&cookie)).await?;
    let overview = gate.overview(&cookie).await?;
    let mut assets = Vec::new();
    for one in at(&overview, &["repositories"])
        .as_array()
        .ok_or("repositories")?
    {
        let asset = at(one, &["assetId"]).as_str().ok_or("an id")?.to_owned();
        let select = format!("/api/assets/v1/repositories/{asset}/select");
        if gate.plane("POST", &select, Some(&cookie)).await?.status == 200 {
            assets.push(asset);
        }
    }
    assert!(assets.len() >= 2, "two assets to compare: {assets:?}");
    let (alpha, beta) = (assets.first().ok_or("alpha")?, assets.get(1).ok_or("beta")?);

    // Admits a scan of an asset and claims it, from one plane or the other.
    let claim = async |plane: SocketAddr, asset: &str| -> Result<Value, Failure> {
        let admitted = http(
            gate.plane,
            "POST",
            "/api/code-security/v1/scans",
            Some(&cookie),
            &[("Content-Type", "application/json")],
            &json!({ "assetId": asset }).to_string(),
        )
        .await?;
        assert_eq!(admitted.status, 202, "{:?}", admitted.body);
        let claimed = http(
            plane,
            "POST",
            "/internal/scans/v1/claim",
            None,
            &[
                ("X-NV-Worker", WORKER_SECRET),
                ("Content-Type", "application/json"),
            ],
            &claim_body(),
        )
        .await?;
        assert_eq!(claimed.status, 200, "{:?}", claimed.body);
        assert_eq!(
            at(&claimed.body, &["scanId"]),
            at(&admitted.body, &["scanId"])
        );
        assert!(!claimed.body.to_string().contains(SECRET_KEY));
        Ok(claimed.body)
    };
    let under = |claimed: &Value| -> Result<(String, String), Failure> {
        let text = |key: &str| at(claimed, &[key]).as_str().map(str::to_owned);
        Ok((
            text("scanId").ok_or("a scan")?,
            text("leaseToken").ok_or("a lease")?,
        ))
    };
    let end = async |claimed: &Value| -> Outcome {
        let (scan, lease) = under(claimed)?;
        let ended = gate
            .worker(
                "POST",
                &format!("/internal/scans/v1/{scan}/end"),
                Some(&lease),
                r#"{"reason":"worker_failed"}"#,
            )
            .await?;
        assert_eq!(ended.status, 200, "{:?}", ended.body);
        Ok(())
    };
    let first = claim(gate.plane, alpha).await?;
    end(&first).await?;
    let again = claim(gate.plane, alpha).await?;
    end(&again).await?;
    let other = claim(gate.plane, beta).await?;
    end(&other).await?;
    let without = claim(gate.dark, alpha).await?;
    end(&without).await?;
    let lent = |claimed: &Value| at(claimed, &["exposure", "key"]).clone();
    assert!(
        lent(&first)
            .as_str()
            .is_some_and(|key| key.len() == 64 && key.bytes().all(|b| b.is_ascii_hexdigit()))
    );
    assert_eq!(lent(&first), lent(&again), "one asset, one key");
    assert_ne!(lent(&first), lent(&other), "another asset, another");
    assert_eq!(
        at(&first, &["exposure", "keyId"]),
        at(&other, &["exposure", "keyId"])
    );
    assert_eq!(
        without.get("exposure"),
        None,
        "a plane without a key lends none"
    );

    // What a publication may say: this plane's key, released lines, known fields.
    let key_id = at(&first, &["exposure", "keyId"])
        .as_str()
        .ok_or("the key's id")?
        .to_owned();
    let running = claim(gate.plane, alpha).await?;
    let (scan, lease) = under(&running)?;
    let tree = gate
        .worker(
            "GET",
            &format!("/internal/scans/v1/{scan}/tree"),
            Some(&lease),
            "",
        )
        .await?;
    let app = at(&tree.body, &["entries"])
        .as_array()
        .into_iter()
        .flatten()
        .find(|entry| at(entry, &["path"]) == "src/app.js")
        .and_then(|entry| at(entry, &["sha"]).as_str())
        .ok_or("src/app.js")?
        .to_owned();
    gate.worker(
        "GET",
        &format!("/internal/scans/v1/{scan}/blob/{app}"),
        Some(&lease),
        "",
    )
    .await?;
    let publication = |scheme: Option<&str>, read: u64, secret: &Value| {
        let mut coverage = json!({ "filesInTree": 4, "eligible": 2, "read": 1, "unreadable": 0, "skipped": {}, "treeTruncated": false,
            "complete": false, "limits": ["secrets_truncated"] });
        if let (Some(scheme), Some(fields)) = (scheme, coverage.as_object_mut()) {
            fields.insert(
                "secrets".to_owned(),
                json!({ "scheme": scheme, "read": read, "truncated": 1, "waived": 0, "inTestPaths": 0, "keyFiles": 0, "keyFilesNotRead": 0 }),
            );
        }
        json!({
            "engine": { "version": "3.0.0", "ruleset": RULESET },
            "findings": [{ "findingId": format!("xs1-{}", "0a".repeat(32)), "ruleId": "SCR-001", "category": "secrets", "severity": "critical", "verdict": "confirmed",
                "title": "t", "why": "why", "fix": "fix", "path": "src/app.js", "line": 1,
                "evidence": { "v": 1, "kind": "fact", "trace": [], "secret": secret } }],
            "coverage": coverage
        })
        .to_string()
    };
    let scheme = format!("xs1:{key_id}:r4:e3:p1");
    let good = json!({ "rule": "stripe-live-key", "count": 2, "lines": [1] });
    let publish = format!("/internal/scans/v1/{scan}/publish");
    for (why, body) in [
        (
            "another key",
            publication(Some("xs1:00000000:r4:e3:p1"), 1, &good),
        ),
        ("no scheme", publication(None, 1, &good)),
        (
            "a scheme out of shape",
            publication(Some(&format!("{scheme}:x")), 1, &good),
        ),
        (
            "the value",
            publication(
                Some(&scheme),
                1,
                &json!({ "rule": "stripe-live-key", "count": 1, "lines": [1], "value": "x" }),
            ),
        ),
        (
            "lines out of order",
            publication(
                Some(&scheme),
                1,
                &json!({ "rule": "stripe-live-key", "count": 1, "lines": [2, 1] }),
            ),
        ),
        (
            "a detector out of shape",
            publication(
                Some(&scheme),
                1,
                &json!({ "rule": "Stripe key", "count": 1, "lines": [1] }),
            ),
        ),
        (
            "an encoding nobody named",
            publication(
                Some(&scheme),
                1,
                &json!({ "rule": "stripe-live-key", "count": 1, "lines": [1], "encoding": "rot13" }),
            ),
        ),
    ] {
        let refused = gate.worker("POST", &publish, Some(&lease), &body).await?;
        assert_eq!(
            (refused.status, at(&refused.body, &["code"])),
            (400, &json!("SCAN_PUBLISH_INVALID")),
            "{why}"
        );
    }
    let kept = gate
        .worker(
            "POST",
            &publish,
            Some(&lease),
            &publication(Some(&scheme), 1, &good),
        )
        .await?;
    assert_eq!(kept.status, 200, "{:?}", kept.body);
    let read = gate
        .plane(
            "GET",
            &format!("/api/code-security/v1/findings?assetId={alpha}"),
            Some(&cookie),
        )
        .await?;
    let shown = at(&read.body, &["tracked"])
        .as_array()
        .and_then(|all| all.first())
        .ok_or("the credential")?;
    assert_eq!(at(shown, &["evidence", "secret"]), &good);

    // A line past the released file, or more files searched than were released, ends the scan.
    for (why, body) in [
        (
            "finding_line_beyond_file",
            publication(
                Some(&scheme),
                1,
                &json!({ "rule": "stripe-live-key", "count": 1, "lines": [1, 900] }),
            ),
        ),
        (
            "coverage_exceeds_released",
            publication(Some(&scheme), 2, &good),
        ),
    ] {
        let running = claim(gate.plane, alpha).await?;
        let (scan, lease) = under(&running)?;
        for step in ["tree".to_owned(), format!("blob/{app}")] {
            let read = gate
                .worker(
                    "GET",
                    &format!("/internal/scans/v1/{scan}/{step}"),
                    Some(&lease),
                    "",
                )
                .await?;
            assert_eq!(read.status, 200);
        }
        let refused = gate
            .worker(
                "POST",
                &format!("/internal/scans/v1/{scan}/publish"),
                Some(&lease),
                &body,
            )
            .await?;
        assert_eq!(refused.status, 409, "{why}: {:?}", refused.body);
    }
    gate.scratch.drop().await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_overreaching_token_serves_nothing() -> Outcome {
    let (gate, _alice, alice_cookie, _bob, _bob_cookie) = start_with(true).await?;
    let setup = gate.to_setup(&alice_cookie).await?;
    let callback = gate.to_callback(&setup, &alice_cookie).await?;
    // Verification asks for metadata alone; a token that also holds contents
    // fails the connection before the token lists anything.
    assert_eq!(
        gate.plane("GET", &callback, Some(&alice_cookie))
            .await?
            .location,
        landing("held")
    );
    let overview = gate.overview(&alice_cookie).await?;
    let connection = first_connection(&overview);
    assert_eq!(
        (at(&connection, &["state"]), at(&connection, &["reason"])),
        (&json!("failed"), &json!("token_scope_mismatch"))
    );
    assert_eq!(
        at(&overview, &["repositories"]).as_array().map(Vec::len),
        Some(0),
        "no repository is known through a connection that failed"
    );
    let log = gate.sim.requests();
    assert!(
        log.iter()
            .any(|entry| entry.method == "POST"
                && entry.path == "/app/installations/7/access_tokens"),
        "a token was asked for"
    );
    assert!(
        log.iter().all(|entry| {
            !entry.path.starts_with("/repos/") && entry.path != "/installation/repositories"
        }),
        "nothing was read with it: {:?}",
        log.iter().map(|entry| &entry.path).collect::<Vec<_>>()
    );
    let mut owner = gate.scratch.owner().await?;
    let (scans, files): (i64, i64) = sqlx::query_as(
        "SELECT (SELECT count(*) FROM nv_code_scans), (SELECT count(*) FROM nv_code_scan_files)",
    )
    .fetch_one(&mut owner)
    .await?;
    owner.close().await?;
    assert_eq!((scans, files), (0, 0), "no scan, no source");
    only_reads_and_token_exchanges(&gate.sim);
    gate.scratch.drop().await
}

/// A claim while a migration runs is refused and the plane serves on; a
/// claim that finds the schema moved from this build's is refused and stops
/// the plane, which then exits failed (`main`). A plane nobody writes to
/// finds it by asking, and a migration still running does not stop it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_moved_schema_stops_the_plane() -> Outcome {
    let (mut gate, ..) = start().await?;
    let reader = gate.scratch.reader().await?;
    let sessions = AuthorityStore::connect_lazy(&reader, StoreLimits::DEFAULT)
        .map_err(|e| format!("{e:?}"))?;
    let asked = |within: Duration| {
        let every = Duration::from_millis(20);
        let found = nv_control_plane::schema_moved(Some(sessions.clone()), None, every);
        async move { tokio::time::timeout(within, found).await.is_ok() }
    };
    let body = claim_body();
    let claim = || gate.worker("POST", "/internal/scans/v1/claim", None, &body);
    assert_eq!(claim().await?.status, 204, "nothing queued");
    let mut owner = gate.scratch.owner().await?;
    sqlx::query("SELECT pg_advisory_lock(562935221)")
        .execute(&mut owner)
        .await?;
    let migrating = claim().await?;
    assert_eq!(
        (migrating.status, at(&migrating.body, &["code"])),
        (503, &json!("ASSETS_UNAVAILABLE"))
    );
    assert!(
        !*gate.schema_moved.borrow(),
        "a migration running stops nothing"
    );
    assert!(
        !asked(Duration::from_millis(300)).await,
        "nor does asking while it runs"
    );
    sqlx::query("SELECT pg_advisory_unlock(562935221)")
        .execute(&mut owner)
        .await?;
    sqlx::query(
        "INSERT INTO nv_schema_migrations(migration_id, checksum) VALUES ('999_newer', 'fixture')",
    )
    .execute(&mut owner)
    .await?;
    owner.close().await?;
    assert!(
        asked(Duration::from_secs(5)).await && !*gate.schema_moved.borrow(),
        "found by asking, before any write"
    );
    let moved = claim().await?;
    assert_eq!(
        (moved.status, at(&moved.body, &["code"])),
        (503, &json!("ASSETS_UNAVAILABLE"))
    );
    assert!(*gate.schema_moved.borrow(), "the plane is told to stop");
    let told = nv_control_plane::schema_moved(
        None,
        Some(gate.schema_moved.clone()),
        Duration::from_secs(60),
    );
    tokio::time::timeout(Duration::from_secs(5), told).await?;
    gate.scratch.drop().await
}

/// The site half's routes, as the browser asks for them.
const SITE_ROUTES: [&str; 10] = [
    "GET /api/assets/v1/sites",
    "POST /api/assets/v1/sites",
    "GET /api/assets/v1/sites/ID",
    "DELETE /api/assets/v1/sites/ID",
    "POST /api/assets/v1/sites/ID/challenge",
    "POST /api/assets/v1/sites/ID/verify",
    "POST /api/assets/v1/sites/ID/policy",
    "DELETE /api/assets/v1/sites/ID/policy",
    "POST /api/assets/v1/sites/ID/observe",
    "GET /api/assets/v1/sites/ID/observations",
];
/// The repository half's, as the browser or GitHub does.
const REPOSITORY_ROUTES: [&str; 34] = [
    "GET /api/code-security/v1/posture",
    "GET /api/code-security/v1/trends",
    "GET /api/code-security/v1/investigation",
    "GET /api/code-security/v1/assurance",
    "POST /api/code-security/v1/assurance/policies/revoke",
    "GET /api/code-security/v1/assets/ID/assurance",
    "POST /api/code-security/v1/assets/ID/assurance/records",
    "GET /api/assets/v1/overview",
    "POST /api/assets/v1/connections/github/start",
    "GET /api/assets/v1/connections/github/setup",
    "GET /api/assets/v1/connections/github/callback",
    "POST /api/assets/v1/connections/ID/verify",
    "POST /api/assets/v1/connections/ID/disconnect",
    "POST /api/assets/v1/repositories/ID/select",
    "POST /api/assets/v1/repositories/ID/deselect",
    "POST /api/assets/v1/webhooks/github",
    "GET /api/code-security/v1/scans",
    "POST /api/code-security/v1/scans",
    "GET /api/code-security/v1/scans/ID",
    "POST /api/code-security/v1/scans/ID/cancel",
    "GET /api/code-security/v1/findings",
    "GET /api/code-security/v1/assets/ID/findings/F/decisions",
    "POST /api/code-security/v1/assets/ID/findings/F/decisions",
    "GET /api/code-security/v1/assets/ID/dependencies",
    "GET /api/code-security/v1/assets/ID/dependencies/sbom",
    "POST /api/code-security/v1/assets/ID/dependencies/consent",
    "DELETE /api/code-security/v1/assets/ID/dependencies/consent",
    "GET /api/code-security/v1/assets/ID/changes",
    "POST /api/code-security/v1/assets/ID/head",
    "GET /api/code-security/v1/watches",
    "GET /api/code-security/v1/assets/ID/watch",
    "POST /api/code-security/v1/assets/ID/watch",
    "DELETE /api/code-security/v1/assets/ID/watch",
    "GET /api/code-security/v1/assets/ID/relationships",
];
/// The repository half's, as a scan worker does.
const WORKER_ROUTES: [&str; 9] = [
    "POST /internal/scans/v1/claim",
    "POST /internal/scans/v1/ID/heartbeat",
    "GET /internal/scans/v1/ID/tree",
    "GET /internal/scans/v1/ID/blob/SHA",
    "POST /internal/scans/v1/ID/blobs",
    "POST /internal/scans/v1/ID/components",
    "POST /internal/scans/v1/ID/lookups",
    "POST /internal/scans/v1/ID/publish",
    "POST /internal/scans/v1/ID/end",
];
const SHARED_ROUTES: [&str; 2] = [
    "GET /api/assets/v1/activity",
    "GET /api/assets/v1/activity/days",
];

/// How many paths `routes` names.
fn paths(routes: &[&str]) -> usize {
    routes
        .iter()
        .filter_map(|route| route.split_once(' '))
        .map(|(_, path)| path)
        .collect::<std::collections::BTreeSet<_>>()
        .len()
}

/// The four deployments there are: accounts alone, either half, and both. A
/// half that is not served is no route at all, signed in or not, so nothing of
/// it answers without its own checks; and each route that is served asks who
/// is calling.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn each_half_is_served_on_its_own_and_an_absent_one_is_no_route() -> Outcome {
    // A route added to either half has to be placed in one of the lists above.
    let declared = |sources: &[&str]| -> usize {
        sources
            .iter()
            .map(|source| source.matches(".route(").count())
            .sum()
    };
    assert_eq!(
        paths(&SITE_ROUTES),
        declared(&[include_str!("../src/sites.rs")])
    );
    assert_eq!(
        paths(&REPOSITORY_ROUTES) + paths(&WORKER_ROUTES) + paths(&SHARED_ROUTES),
        declared(&[
            include_str!("../src/assets.rs"),
            include_str!("../src/scans.rs"),
            include_str!("../src/dependencies.rs"),
            include_str!("../src/changes.rs"),
            include_str!("../src/head.rs"),
            include_str!("../src/repo_watch.rs"),
            include_str!("../src/relationships.rs"),
            include_str!("../src/posture.rs"),
            include_str!("../src/trends.rs"),
            include_str!("../src/activity.rs"),
            include_str!("../src/investigation.rs"),
            include_str!("../src/assurance.rs"),
        ])
    );

    let (gate, _, alice, _, _) = start().await?;
    let id = "00000000-0000-4000-8000-000000000000";
    for (repositories, sites) in [(false, false), (false, true), (true, false), (true, true)] {
        let routes = nv_control_plane::router_for(
            Some(Authority::new(gate.assets.sessions.clone(), false)),
            repositories.then(|| gate.assets.clone()),
            sites.then(|| SitePlane::new(gate.assets.core.clone(), Sites::default())),
        );
        let halves: [(bool, &[&str]); 4] = [
            (sites, &SITE_ROUTES),
            (repositories, &REPOSITORY_ROUTES),
            (repositories, &WORKER_ROUTES),
            (sites || repositories, &SHARED_ROUTES),
        ];
        for (served, listed) in halves {
            for route in listed {
                let (method, path) = route.split_once(' ').ok_or("a method and a path")?;
                for cookie in [None, Some(alice.as_str())] {
                    let mut request = axum::extract::Request::builder()
                        .method(method)
                        .uri(path.replace("ID", id));
                    if let Some(value) = cookie {
                        request = request.header("cookie", format!("{ACCOUNT_COOKIE}={value}"));
                    }
                    let answer = tower::ServiceExt::oneshot(
                        routes.clone(),
                        request.body(axum::body::Body::empty())?,
                    )
                    .await?;
                    let status = answer.status().as_u16();
                    let bytes = axum::body::to_bytes(answer.into_body(), 1 << 20).await?;
                    let body: Value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
                    let code = body.get("code").and_then(Value::as_str).unwrap_or_default();
                    let said = format!(
                        "{route}, repositories {repositories}, sites {sites}, signed in {}: {status} {code}",
                        cookie.is_some()
                    );
                    if !served {
                        assert_eq!((status, code), (404, "NOT_FOUND"), "{said}");
                        continue;
                    }
                    assert!(code != "NOT_FOUND" && status != 405, "{said}");
                    if WORKER_ROUTES.contains(route) {
                        assert_eq!((status, code), (401, "SCAN_WORKER_REFUSED"), "{said}");
                    } else if path.ends_with("/webhooks/github") {
                        assert_eq!(status, 401, "{said}");
                    } else if cookie.is_none() && !path.contains("/connections/github/") {
                        assert_eq!((status, code), (401, "ACCOUNT_SIGNED_OUT"), "{said}");
                    }
                }
            }
        }
    }
    gate.scratch.drop().await
}
