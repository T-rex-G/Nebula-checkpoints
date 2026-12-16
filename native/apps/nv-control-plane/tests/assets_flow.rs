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
use std::time::Duration;

use nv_authority_pg::assets::AssetStore;
use nv_authority_pg::{AuthorityStore, Limits as StoreLimits};
use nv_control_plane::assets::Assets;
use nv_control_plane::authority::{ACCOUNT_COOKIE, Authority};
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
}

fn scenario(plane_base: &str) -> Value {
    let files = |name: &str| json!([{ "path": "README.md", "content": format!("# {name}\n") }, { "path": "src/app.js", "content": "export const answer = 42;\n" }]);
    json!({
        "app_id": 42,
        "app_slug": "nebulavisory-dev",
        "client_id": "Iv1simclient",
        "client_secret": CLIENT_SECRET,
        "setup_url": format!("{plane_base}/api/assets/v1/connections/github/setup"),
        "users": [
            { "id": 900, "login": "octo-owner", "installations": [7, 9] },
            { "id": 901, "login": "someone-else", "installations": [8] }
        ],
        "install_as": { "user": 900, "installation": 7 },
        "installations": [
            { "id": 7, "account": { "id": 900, "login": "octo-owner", "type": "User" }, "repository_selection": "selected",
              "permissions": { "contents": "read", "metadata": "read" }, "suspended": false, "repositories": [101, 102] },
            { "id": 8, "account": { "id": 901, "login": "someone-else", "type": "User" }, "repository_selection": "selected",
              "permissions": { "contents": "read", "metadata": "read" }, "suspended": false, "repositories": [201] },
            { "id": 9, "account": { "id": 900, "login": "octo-owner", "type": "User" }, "repository_selection": "all",
              "permissions": { "contents": "read", "metadata": "read" }, "suspended": false, "repositories": [101, 102] }
        ],
        "repositories": [
            { "id": 101, "full_name": "octo-owner/alpha", "default_branch": "main", "private": true, "files": files("alpha") },
            { "id": 102, "full_name": "octo-owner/beta", "default_branch": "main", "private": false, "files": files("beta") },
            { "id": 201, "full_name": "someone-else/gamma", "default_branch": "main", "private": true, "files": files("gamma") }
        ],
        "token_overreach": false
    })
}

async fn start() -> Result<(Gate, Account, String, Account, String), Failure> {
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
    let sim = Sim::new(scenario(&plane_base), key.public_der())?;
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
    let assets = Assets::new(
        sessions.clone(),
        ACCOUNT_COOKIE,
        store,
        github,
        plane_base.clone(),
    );
    let routes = nv_control_plane::router_for(Some(Authority::new(sessions, false)), Some(assets));
    tokio::spawn(async move {
        nv_control_plane::serve(
            plane_listener,
            routes,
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
        deliveries, 2,
        "one row per delivery id, none for an unsigned or malformed one"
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
    gate.scratch.drop().await
}
