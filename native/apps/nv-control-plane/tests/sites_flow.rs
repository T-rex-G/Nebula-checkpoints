//! The site routes (NX-6 continuation, mission §6) over HTTP, on a real
//! PostgreSQL (the scratch database of the store's tests), driven as the
//! browser drives them through the server: an owner registers a domain or a
//! host, proves control of it, approves passive monitoring, observes it,
//! revokes and removes it; every refusal reaches the owner with its code;
//! another workspace and a signed-out caller change nothing; a result that
//! arrives after a revocation, a removal or a new proof is refused as stale;
//! and the default deployment reads nothing.
//!
//! Three planes serve one store: one with a fixture probe and the local lab's
//! names, one whose probe holds each read until the test releases it, and one
//! as production is (nothing read, public names only). None has a GitHub App,
//! key or issuer: the site routes need none. Nothing here leaves
//! the machine; every row and name is synthetic; the database and roles are
//! dropped at the end.

// Each test is one scenario, read top to bottom.
#![allow(clippy::too_many_lines)]

use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use nv_authority::clock::rfc3339_text;
use nv_authority::public_read::Approval;
use nv_authority::session::Instant;
use nv_authority::site::Policy;
use nv_authority_pg::assets::AssetStore;
use nv_authority_pg::{AuthorityStore, Limits as StoreLimits};
use nv_contracts::envelope::CORRELATION_HEADER;
use nv_control_plane::assets::Core;
use nv_control_plane::authority::{ACCOUNT_COOKIE, Authority};
use nv_control_plane::probe::{Fetched, Fixture, Probe, Scenario, SiteProbe, now};
use nv_control_plane::site_schedule::{run, turn};
use nv_control_plane::sites::{READS_AT_ONCE, SitePlane, Sites};
use serde_json::{Value, json};
use sqlx::Connection;
use tokio::sync::Notify;

#[path = "../../../crates/nv-authority-pg/tests/common/mod.rs"]
mod common;

use common::{
    ASSET_WRITES, Account, Failure, Outcome, Scratch, account, new_lineage, session, value_of,
};

const SITES: &str = "/api/assets/v1/sites";
/// Monitoring of everything a host is observed for, hourly, a few times a day, for a day.
const HOST_CLASSES: [&str; 2] = ["security_headers", "tls_certificate"];
/// The lab host most scenarios register.
const HOST: &str = "www.shop.test";

/// One HTTP/1.1 exchange on a fresh connection.
#[derive(Debug)]
struct Reply {
    status: u16,
    headers: Vec<(String, String)>,
    body: Value,
}

impl Reply {
    fn at(&self, path: &[&str]) -> &Value {
        path.iter().fold(&self.body, |value, key| {
            value.get(*key).unwrap_or(&Value::Null)
        })
    }

    fn text(&self, path: &[&str]) -> String {
        self.at(path).as_str().unwrap_or_default().to_owned()
    }

    fn code(&self) -> String {
        self.text(&["code"])
    }

    fn refusal(&self) -> (u16, String) {
        (self.status, self.code())
    }

    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(seen, _)| seen.eq_ignore_ascii_case(name))
            .map(|(_, value)| value.as_str())
    }
}

async fn http(
    address: SocketAddr,
    method: &'static str,
    target: &str,
    cookie: Option<&str>,
    body: Option<&str>,
) -> Result<Reply, Failure> {
    use std::fmt::Write as _;
    let payload = body.unwrap_or_default();
    let mut request = format!(
        "{method} {target} HTTP/1.1\r\nHost: {address}\r\nConnection: close\r\nContent-Length: {}\r\n",
        payload.len()
    );
    if body.is_some() {
        request.push_str("Content-Type: application/json\r\n");
    }
    if let Some(value) = cookie {
        let _ = write!(request, "Cookie: {ACCOUNT_COOKIE}={value}\r\n");
    }
    request.push_str("\r\n");
    request.push_str(payload);
    let raw = tokio::task::spawn_blocking(move || -> Result<String, std::io::Error> {
        let mut stream = TcpStream::connect(address)?;
        stream.set_read_timeout(Some(Duration::from_secs(20)))?;
        stream.write_all(request.as_bytes())?;
        let mut answer = String::new();
        stream.read_to_string(&mut answer)?;
        Ok(answer)
    })
    .await??;
    let (head, rest) = raw.split_once("\r\n\r\n").unwrap_or((&raw, ""));
    let mut lines = head.lines();
    let status = lines
        .next()
        .and_then(|line| line.split(' ').nth(1))
        .and_then(|code| code.parse().ok())
        .ok_or("an HTTP status")?;
    let headers = lines
        .filter_map(|line| line.split_once(':'))
        .map(|(name, value)| (name.trim().to_ascii_lowercase(), value.trim().to_owned()))
        .collect();
    Ok(Reply {
        status,
        headers,
        body: serde_json::from_str(rest.trim()).unwrap_or(Value::Null),
    })
}

/// A probe that holds each page and certificate read until the test releases
/// it, then answers as the fixture does: the window in which an owner revokes,
/// removes or proves again while an observation is in flight. DNS reads pass
/// straight through.
#[derive(Debug, Clone)]
struct Held {
    inner: Fixture,
    release: Arc<Notify>,
    /// How many pages and certificates it was asked to read.
    reads: Arc<AtomicUsize>,
}

impl Held {
    /// Counts the read, then waits. The wait exists before the count says so:
    /// a release that follows the count always reaches it.
    async fn held(&self) {
        let released = self.release.notified();
        self.reads.fetch_add(1, Ordering::SeqCst);
        released.await;
    }
}

impl SiteProbe for Held {
    fn txt<'a>(&'a self, host: &'a str, name: &'a str) -> Probe<'a, nv_authority::site::Answer> {
        self.inner.txt(host, name)
    }

    fn get<'a>(&'a self, host: &'a str, path: &'a str) -> Probe<'a, Option<Fetched>> {
        Box::pin(async move {
            self.held().await;
            self.inner.get(host, path).await
        })
    }

    fn certificate<'a>(&'a self, host: &'a str) -> Probe<'a, Option<Value>> {
        Box::pin(async move {
            self.held().await;
            self.inner.certificate(host).await
        })
    }
}

/// The one name [`Approved`] may read.
const APPROVED: &str = "shop.example.com";

/// A probe with an operator's approval, over the fixture: proof of
/// [`APPROVED`] and its headers, and nothing else.
#[derive(Debug)]
struct Approved {
    inner: Fixture,
    approval: Approval,
}

impl Approved {
    fn over(inner: Fixture) -> Result<Self, Failure> {
        let at = |hours: i64| {
            let micros = now()
                .micros()
                .saturating_add(hours.saturating_mul(3_600_000_000));
            rfc3339_text(Instant::from_micros(micros))
        };
        let approval = serde_json::from_value(json!({
            "version": 1, "origin": "https://genesis.nebulavisory.com",
            "targets": [APPROVED], "purposes": ["control_proof", "security_headers"],
            "notBefore": at(-1), "notAfter": at(1), "dailyReads": 10,
            "approvedBy": "The lab", "reference": "this test"
        }))?;
        Ok(Self { inner, approval })
    }
}

impl SiteProbe for Approved {
    fn approval(&self) -> Option<&Approval> {
        Some(&self.approval)
    }

    fn txt<'a>(&'a self, host: &'a str, name: &'a str) -> Probe<'a, nv_authority::site::Answer> {
        self.inner.txt(host, name)
    }

    fn get<'a>(&'a self, host: &'a str, path: &'a str) -> Probe<'a, Option<Fetched>> {
        self.inner.get(host, path)
    }

    fn certificate<'a>(&'a self, host: &'a str) -> Probe<'a, Option<Value>> {
        self.inner.certificate(host)
    }
}

/// A signed-in account and its session cookie.
struct Who {
    account: Account,
    cookie: String,
}

struct Gate {
    scratch: Scratch,
    core: Core,
    /// The fixture probe, the local lab's names.
    plane: SocketAddr,
    /// As production is: nothing read, public names only.
    dark: SocketAddr,
    /// The held probe over the same fixture.
    held: SocketAddr,
    /// The same fixture, read for one approved name only.
    approved: SocketAddr,
    sites: Fixture,
    release: Arc<Notify>,
    /// How many reads the held probe was asked for.
    reads: Arc<AtomicUsize>,
}

/// Serves the site routes over `core` with no repository half, as a deployment
/// without a GitHub App does; it must be called within the runtime.
fn serve(core: &Core, sites: Sites) -> Result<SocketAddr, Failure> {
    let listener =
        nv_control_plane::listen("127.0.0.1:0".parse()?, &nv_control_plane::Limits::DEFAULT)?;
    let address = listener.local_addr()?;
    let routes = nv_control_plane::router_for(
        Some(Authority::new(core.sessions.clone(), false)),
        None,
        Some(SitePlane::new(core.clone(), sites)),
    );
    tokio::spawn(async move {
        nv_control_plane::serve(
            listener,
            routes,
            &nv_control_plane::Limits::DEFAULT,
            std::future::pending(),
        )
        .await;
    });
    Ok(address)
}

async fn start() -> Result<(Gate, Who, Who), Failure> {
    let mut scratch = Scratch::new().await?;
    let reader = scratch.reader().await?;
    let writer = scratch.role(&ASSET_WRITES).await?;
    let mut owner = scratch.owner().await?;
    let (alice, bob) = (account(&mut owner).await?, account(&mut owner).await?);
    let (alice_cookie, bob_cookie) = (value_of(None), value_of(None));
    for (who, cookie) in [(&alice, &alice_cookie), (&bob, &bob_cookie)] {
        session(
            &mut owner,
            who,
            cookie,
            &new_lineage(),
            Some("10 minutes"),
            "12 hours",
        )
        .await?;
    }
    owner.close().await?;

    let sessions = AuthorityStore::connect_lazy(&reader, StoreLimits::DEFAULT)
        .map_err(|e| format!("{e:?}"))?;
    let store = AssetStore::connect_lazy_in(&writer, "public", StoreLimits::DEFAULT)
        .map_err(|e| format!("{e:?}"))?;
    store.verify_role().await.map_err(|e| format!("{e:?}"))?;
    let core = Core {
        sessions,
        cookie: ACCOUNT_COOKIE,
        store,
    };

    let sites = Fixture::new();
    let release = Arc::new(Notify::new());
    let reads = Arc::new(AtomicUsize::new(0));
    let plane = serve(&core, Sites::new(Arc::new(sites.clone()), Policy::LocalLab))?;
    let dark = serve(&core, Sites::default())?;
    let held = serve(
        &core,
        Sites::new(
            Arc::new(Held {
                inner: sites.clone(),
                release: release.clone(),
                reads: reads.clone(),
            }),
            Policy::LocalLab,
        ),
    )?;
    let approved = Approved::over(sites.clone())?;
    let approved = serve(&core, Sites::new(Arc::new(approved), Policy::Customer))?;
    Ok((
        Gate {
            scratch,
            core,
            plane,
            dark,
            held,
            approved,
            sites,
            release,
            reads,
        },
        Who {
            account: alice,
            cookie: alice_cookie,
        },
        Who {
            account: bob,
            cookie: bob_cookie,
        },
    ))
}

impl Gate {
    async fn on(
        &self,
        plane: SocketAddr,
        method: &'static str,
        target: &str,
        cookie: Option<&str>,
        body: Option<&Value>,
    ) -> Result<Reply, Failure> {
        let body = body.map(Value::to_string);
        http(plane, method, target, cookie, body.as_deref()).await
    }

    /// On the main plane, as `who`.
    async fn ask(
        &self,
        who: &Who,
        method: &'static str,
        target: &str,
        body: Option<&Value>,
    ) -> Result<Reply, Failure> {
        let who = Some(who.cookie.as_str());
        let answer = self.on(self.plane, method, target, who, body).await?;
        // Whatever was done, what the sites come to is what they come to one by one.
        if answer.status == 200 {
            let listed = self.on(self.plane, "GET", SITES, who, None).await?;
            assert_eq!(listed.status, 200, "{:?}", listed.body);
            assert_eq!(
                listed.at(&["totals"]),
                &counted(&listed),
                "{method} {target}"
            );
        }
        Ok(answer)
    }

    /// One statement on the owner's connection, for the asset `asset`.
    async fn sql(&self, statement: &'static str, asset: &str) -> Outcome {
        let mut owner = self.scratch.owner().await?;
        sqlx::query(statement)
            .bind(asset)
            .execute(&mut owner)
            .await?;
        owner.close().await?;
        Ok(())
    }

    /// One count on the owner's connection, for the asset `asset`.
    async fn count(&self, query: &'static str, asset: &str) -> Result<i64, Failure> {
        let mut owner = self.scratch.owner().await?;
        let found: i64 = sqlx::query_scalar(query)
            .bind(asset)
            .fetch_one(&mut owner)
            .await?;
        owner.close().await?;
        Ok(found)
    }

    /// The site audit of a workspace: decision and reason, in order.
    async fn audit(&self, workspace: &str) -> Result<Vec<(String, String)>, Failure> {
        let mut owner = self.scratch.owner().await?;
        let rows = sqlx::query_as(
            "SELECT decision, reason FROM nv_asset_audit WHERE workspace_id = $1::uuid AND stage = 'site' ORDER BY at, audit_id",
        )
        .bind(workspace)
        .fetch_all(&mut owner)
        .await?;
        owner.close().await?;
        Ok(rows)
    }

    async fn register(&self, who: &Who, kind: &str, target: &str) -> Result<String, Failure> {
        let made = self
            .ask(
                who,
                "POST",
                SITES,
                Some(&json!({ "kind": kind, "target": target })),
            )
            .await?;
        assert_eq!(made.status, 201, "{target}: {:?}", made.body);
        Ok(made.text(&["site", "assetId"]))
    }

    async fn issue(&self, who: &Who, asset: &str, method: &str) -> Result<Reply, Failure> {
        let issued = self
            .ask(
                who,
                "POST",
                &format!("{SITES}/{asset}/challenge"),
                Some(&json!({ "method": method })),
            )
            .await?;
        assert_eq!(issued.status, 201, "{:?}", issued.body);
        Ok(issued)
    }

    /// Publishes what `issued` asks at `target`, beside the site's own pages,
    /// certificate and email policy.
    fn publish(&self, target: &str, issued: &Reply) -> Outcome {
        let mut scenario = site_scenario(target);
        if issued.text(&["method"]) == "dns_txt" {
            scenario.txt.insert(
                issued.text(&["instructions", "name"]),
                vec![issued.text(&["instructions", "value"])],
            );
        } else {
            let url = issued.text(&["instructions", "url"]);
            let path = url
                .strip_prefix(&format!("https://{target}"))
                .ok_or("a URL on the site itself")?;
            scenario
                .well_known
                .insert(path.to_owned(), issued.text(&["instructions", "body"]));
        }
        self.sites.set(target, scenario);
        Ok(())
    }

    /// Registers `target`, proves it by `method` on the main plane: its asset id.
    async fn verified(
        &self,
        who: &Who,
        kind: &str,
        target: &str,
        method: &str,
    ) -> Result<String, Failure> {
        let asset = self.register(who, kind, target).await?;
        self.prove(who, &asset, target, method).await?;
        Ok(asset)
    }

    async fn prove(&self, who: &Who, asset: &str, target: &str, method: &str) -> Outcome {
        let issued = self.issue(who, asset, method).await?;
        self.publish(target, &issued)?;
        let proven = self
            .ask(who, "POST", &format!("{SITES}/{asset}/verify"), None)
            .await?;
        assert_eq!(
            (proven.status, proven.text(&["verdict"])),
            (200, "verified".to_owned()),
            "{:?}",
            proven.body
        );
        Ok(())
    }

    async fn approve(
        &self,
        who: &Who,
        asset: &str,
        classes: &[&str],
        daily_budget: u32,
    ) -> Result<Reply, Failure> {
        self.ask(
            who,
            "POST",
            &format!("{SITES}/{asset}/policy"),
            Some(&json!({
                "classes": classes, "intervalSeconds": 3600, "dailyBudget": daily_budget, "lifetimeSeconds": 86_400,
            })),
        )
        .await
    }

    async fn observe(&self, who: &Who, asset: &str, class: &str) -> Result<Reply, Failure> {
        self.ask(
            who,
            "POST",
            &format!("{SITES}/{asset}/observe"),
            Some(&json!({ "class": class })),
        )
        .await
    }
}

/// What a lab site serves besides a challenge: its landing page's headers,
/// its certificate, and its email policy.
fn site_scenario(target: &str) -> Scenario {
    Scenario {
        txt: BTreeMap::from([
            (target.to_owned(), vec!["v=spf1 -all".to_owned()]),
            (
                format!("_dmarc.{target}"),
                vec!["v=DMARC1; p=none".to_owned()],
            ),
        ]),
        headers: BTreeMap::from([
            (
                "Strict-Transport-Security".to_owned(),
                "max-age=63072000".to_owned(),
            ),
            ("Server".to_owned(), "lab".to_owned()),
            ("Set-Cookie".to_owned(), "a=b".to_owned()),
        ]),
        certificate: Some(json!({
            "subject": format!("CN={target}"), "issuer": "CN=Lab CA",
            "notBefore": "2026-01-01T00:00:00Z", "notAfter": "2027-01-01T00:00:00Z", "names": [target],
        })),
        ..Scenario::default()
    }
}

/// The reasons of `audit`, in order.
fn reasons(audit: &[(String, String)]) -> Vec<&str> {
    audit.iter().map(|(_, reason)| reason.as_str()).collect()
}

/// Whether `wanted` appears in `seen` in this order, other entries between.
fn in_order(seen: &[&str], wanted: &[&str]) -> bool {
    let mut rest = seen.iter();
    wanted.iter().all(|one| rest.any(|seen| seen == one))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_site_is_registered_proven_monitored_revoked_and_removed() -> Outcome {
    let (gate, alice, _bob) = start().await?;

    let made = gate
        .ask(
            &alice,
            "POST",
            SITES,
            Some(&json!({ "kind": "host", "target": "WWW.Shop.test" })),
        )
        .await?;
    assert_eq!(made.status, 201, "{:?}", made.body);
    assert_eq!(
        (
            made.text(&["site", "target"]),
            made.text(&["site", "state"]),
            made.text(&["site", "kind"])
        ),
        (HOST.to_owned(), "pending".to_owned(), "host".to_owned()),
        "lowered, pending"
    );
    assert_eq!(made.at(&["site", "policy"]), &Value::Null);
    assert_eq!(made.at(&["site", "epoch"]), &json!(1));
    assert_eq!(made.header("cache-control"), Some("no-store"));
    assert!(
        made.header(CORRELATION_HEADER)
            .is_some_and(|id| !id.is_empty())
    );
    let asset = made.text(&["site", "assetId"]);
    let one = format!("{SITES}/{asset}");

    let listed = gate.ask(&alice, "GET", SITES, None).await?;
    assert_eq!(listed.status, 200);
    assert_eq!(listed.at(&["sites"]).as_array().map(Vec::len), Some(1));
    let read = gate.ask(&alice, "GET", &one, None).await?;
    assert_eq!((read.status, read.at(&["site"])), (200, made.at(&["site"])));

    // The token is given once, in the answer: the store keeps its digest, and no row or audit holds it.
    let issued = gate.issue(&alice, &asset, "https_well_known").await?;
    let challenge = issued.text(&["challengeId"]);
    assert_eq!(
        issued.text(&["instructions", "url"]),
        format!("https://{HOST}/.well-known/nebulavisory-verification/{challenge}")
    );
    let token = issued.text(&["instructions", "body"]);
    assert_eq!(token.len(), 43);
    assert_ne!(issued.text(&["expiresAt"]), "");
    assert_eq!(issued.header("cache-control"), Some("no-store"));
    for kept in [
        "SELECT count(*) FROM nv_asset_site_challenges c WHERE position($1 in c::text) > 0",
        "SELECT count(*) FROM nv_asset_audit a WHERE position($1 in a::text) > 0",
    ] {
        assert_eq!(
            gate.count(kept, &token).await?,
            0,
            "the token is kept nowhere: {kept}"
        );
    }

    // Come back to, the site says a challenge is open and until when, never its value.
    let open = gate.ask(&alice, "GET", &one, None).await?;
    assert_eq!(
        open.at(&["site", "challenge"]),
        &json!({ "method": "https_well_known", "expiresAt": issued.text(&["expiresAt"]) })
    );
    assert!(!open.at(&["site"]).to_string().contains(&token));

    // Nothing published there yet: absent, and the challenge stays open for the next read.
    gate.sites.set(HOST, site_scenario(HOST));
    let verify = format!("{one}/verify");
    let absent = gate.ask(&alice, "POST", &verify, None).await?;
    assert_eq!(
        absent.refusal(),
        (409, "SITE_VERIFICATION_ABSENT".to_owned())
    );
    let still = gate.ask(&alice, "GET", &one, None).await?;
    assert_eq!(
        still.at(&["site", "challenge"]),
        open.at(&["site", "challenge"])
    );
    assert_eq!(
        gate.count(
            "SELECT count(*) FROM nv_asset_site_challenges WHERE asset_id = $1::uuid AND reads = 1 AND outcome IS NULL",
            &asset
        )
        .await?,
        1
    );

    gate.publish(HOST, &issued)?;
    let proven = gate.ask(&alice, "POST", &verify, None).await?;
    assert_eq!(
        (proven.status, proven.text(&["verdict"])),
        (200, "verified".to_owned())
    );
    assert_eq!(
        (
            proven.text(&["site", "state"]),
            proven.text(&["site", "verifiedMethod"])
        ),
        ("verified".to_owned(), "https_well_known".to_owned())
    );
    assert_ne!(proven.text(&["site", "verifiedUntil"]), "");
    assert_eq!(
        proven.at(&["site", "epoch"]),
        &json!(2),
        "a proof moves the epoch"
    );
    assert_eq!(proven.at(&["site", "challenge"]), &Value::Null);
    let spent = gate.ask(&alice, "POST", &verify, None).await?;
    assert_eq!(
        spent.refusal(),
        (409, "SITE_CHALLENGE_REQUIRED".to_owned()),
        "a proof uses its challenge up"
    );

    let approved = gate.approve(&alice, &asset, &HOST_CLASSES, 2).await?;
    assert_eq!(approved.status, 200, "{:?}", approved.body);
    assert_eq!(
        approved.at(&["site", "policy", "classes"]),
        &json!(HOST_CLASSES)
    );
    assert_eq!(approved.at(&["site", "policy", "expired"]), &json!(false));

    let headers = gate.observe(&alice, &asset, "security_headers").await?;
    assert_eq!(
        (headers.status, headers.text(&["state"])),
        (200, "recorded".to_owned())
    );
    assert_eq!(
        headers.at(&["result"]),
        &json!({ "status": 200, "headers": { "strict-transport-security": "max-age=63072000" } }),
        "only the allow-listed headers are kept"
    );
    let mut owner = gate.scratch.owner().await?;
    let (state, kept): (String, Option<String>) = sqlx::query_as(
        "SELECT state, result::text FROM nv_asset_site_observations WHERE observation_id = $1::uuid",
    )
    .bind(headers.text(&["observationId"]))
    .fetch_one(&mut owner)
    .await?;
    owner.close().await?;
    assert_eq!(state, "recorded");
    assert_eq!(
        kept.map(|text| serde_json::from_str::<Value>(&text))
            .transpose()?
            .as_ref(),
        Some(headers.at(&["result"]))
    );

    let observations = "SELECT count(*) FROM nv_asset_site_observations WHERE asset_id = $1::uuid";
    let before = gate.count(observations, &asset).await?;
    let again = gate.observe(&alice, &asset, "security_headers").await?;
    assert_eq!(
        again.refusal(),
        (429, "SITE_OBSERVATION_TOO_SOON".to_owned())
    );
    assert_eq!(
        gate.count(observations, &asset).await?,
        before,
        "a refusal admits nothing"
    );
    let certificate = gate.observe(&alice, &asset, "tls_certificate").await?;
    assert_eq!(
        (certificate.status, certificate.text(&["state"])),
        (200, "recorded".to_owned())
    );
    assert_eq!(
        certificate.text(&["result", "subject"]),
        format!("CN={HOST}")
    );
    let listed = gate.ask(&alice, "GET", SITES, None).await?;
    let of = |key: &str| listed.at(&["totals", key]).as_i64();
    assert_eq!(
        [
            "sites",
            "proven",
            "checksAllowed",
            "checksCurrent",
            "checksNever"
        ]
        .map(of),
        [Some(1), Some(1), Some(2), Some(2), Some(0)]
    );
    assert_ne!(
        listed.at(&["totals", "findings"]),
        &json!([]),
        "one header alone shows findings"
    );
    let unnamed = gate.observe(&alice, &asset, "dns_email_policy").await?;
    assert_eq!(
        unnamed.refusal(),
        (403, "SITE_OBSERVATION_CLASS_NOT_ALLOWED".to_owned())
    );

    let policy = format!("{one}/policy");
    let revoked = gate.ask(&alice, "DELETE", &policy, None).await?;
    assert_eq!(revoked.status, 200);
    assert_eq!(revoked.at(&["site", "policy"]), &Value::Null);
    assert_eq!(
        revoked.at(&["site", "epoch"]),
        &json!(3),
        "a revocation moves the epoch"
    );
    let after = gate.observe(&alice, &asset, "tls_certificate").await?;
    assert_eq!(
        after.refusal(),
        (409, "SITE_OBSERVATION_NO_POLICY".to_owned())
    );
    let twice = gate.ask(&alice, "DELETE", &policy, None).await?;
    assert_eq!(
        (twice.status, twice.at(&["site"])),
        (200, revoked.at(&["site"])),
        "revoked already: the site as it stands"
    );

    let removed = gate.ask(&alice, "DELETE", &one, None).await?;
    assert_eq!(
        (removed.status, removed.body.clone()),
        (200, json!({ "state": "removed" }))
    );
    let gone = gate.ask(&alice, "GET", &one, None).await?;
    assert_eq!(
        (gone.status, gone.text(&["site", "state"])),
        (200, "removed".to_owned())
    );
    let listed = gate.ask(&alice, "GET", SITES, None).await?;
    assert_eq!(listed.at(&["sites"]), &json!([]));
    let late = gate
        .ask(
            &alice,
            "POST",
            &format!("{one}/challenge"),
            Some(&json!({ "method": "dns_txt" })),
        )
        .await?;
    assert_eq!(late.refusal(), (404, "ASSET_NOT_FOUND".to_owned()));
    let late = gate.observe(&alice, &asset, "tls_certificate").await?;
    assert_eq!(
        late.refusal(),
        (409, "SITE_OBSERVATION_SITE_REMOVED".to_owned())
    );
    let anew = gate.register(&alice, "host", HOST).await?;
    assert_ne!(anew, asset, "registered again, it is another site");

    let audit = gate.audit(&alice.account.workspace).await?;
    assert!(
        in_order(
            &reasons(&audit),
            &[
                "site_registered",
                "site_challenge_issued",
                "site_verification_absent",
                "site_verified",
                "site_policy_approved",
                "site_observation_admitted",
                "site_observation_recorded",
                "site_observation_too_soon",
                "site_observation_class_not_allowed",
                "site_policy_revoked",
                "site_observation_no_policy",
                "site_removed",
                "site_observation_site_removed",
                "site_registered",
            ]
        ),
        "{audit:?}"
    );
    assert!(
        audit
            .iter()
            .filter(|(_, reason)| reason.ends_with("too_soon") || reason.ends_with("absent"))
            .all(|(decision, _)| decision == "deny"),
        "a refusal is audited as one: {audit:?}"
    );

    // A domain is proven by its DNS record, and observed for its email policy.
    let domain = gate.register(&alice, "domain", "shop.test").await?;
    let issued = gate.issue(&alice, &domain, "dns_txt").await?;
    assert_eq!(
        issued.text(&["instructions", "name"]),
        "_nebulavisory-challenge.shop.test"
    );
    let value = issued.text(&["instructions", "value"]);
    let token = value
        .strip_prefix(&format!("nv1={}.", issued.text(&["challengeId"])))
        .ok_or("nv1=<challenge id>.<token>")?;
    assert_eq!(token.len(), 43);
    gate.publish("shop.test", &issued)?;
    let proven = gate
        .ask(&alice, "POST", &format!("{SITES}/{domain}/verify"), None)
        .await?;
    assert_eq!(proven.text(&["site", "verifiedMethod"]), "dns_txt");
    assert_eq!(
        gate.approve(&alice, &domain, &["dns_email_policy"], 1)
            .await?
            .status,
        200
    );
    let policy = gate.observe(&alice, &domain, "dns_email_policy").await?;
    assert_eq!(
        (policy.status, policy.at(&["result"])),
        (
            200,
            &json!({ "spf": ["v=spf1 -all"], "dmarc": ["v=DMARC1; p=none"] })
        )
    );

    gate.scratch.drop().await
}

/// Starts an observation on the held plane, and waits until its read is under way.
async fn held_observation(
    gate: &Gate,
    who: &Who,
    asset: &str,
    class: &str,
) -> Result<tokio::task::JoinHandle<Result<Reply, Failure>>, Failure> {
    let before = gate.reads.load(Ordering::SeqCst);
    let (plane, cookie) = (gate.held, who.cookie.clone());
    let (target, body) = (
        format!("{SITES}/{asset}/observe"),
        json!({ "class": class }).to_string(),
    );
    let task = tokio::spawn(async move {
        http(
            plane,
            "POST",
            &target,
            Some(cookie.as_str()),
            Some(body.as_str()),
        )
        .await
    });
    asked(gate, before.saturating_add(1)).await?;
    Ok(task)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_result_after_a_revocation_a_removal_or_a_new_proof_is_stale() -> Outcome {
    let (gate, alice, _bob) = start().await?;
    let asset = gate
        .verified(&alice, "host", HOST, "https_well_known")
        .await?;
    assert_eq!(
        gate.approve(&alice, &asset, &HOST_CLASSES, 4).await?.status,
        200
    );
    let stale = "SELECT count(*) FROM nv_asset_site_observations WHERE asset_id = $1::uuid AND state = 'stale' AND result IS NULL";

    // Revoked while the certificate is read.
    let task = held_observation(&gate, &alice, &asset, "tls_certificate").await?;
    let revoked = gate
        .ask(&alice, "DELETE", &format!("{SITES}/{asset}/policy"), None)
        .await?;
    assert_eq!(revoked.status, 200);
    gate.release.notify_one();
    let late = task.await??;
    assert_eq!(late.refusal(), (409, "SITE_OBSERVATION_STALE".to_owned()));
    assert_eq!(
        gate.count(stale, &asset).await?,
        1,
        "marked stale, nothing kept"
    );

    // Removed while the headers are read.
    assert_eq!(
        gate.approve(&alice, &asset, &HOST_CLASSES, 4).await?.status,
        200
    );
    let task = held_observation(&gate, &alice, &asset, "security_headers").await?;
    let removed = gate
        .ask(&alice, "DELETE", &format!("{SITES}/{asset}"), None)
        .await?;
    assert_eq!(removed.status, 200);
    gate.release.notify_one();
    let late = task.await??;
    assert_eq!(late.refusal(), (409, "SITE_OBSERVATION_STALE".to_owned()));
    assert_eq!(gate.count(stale, &asset).await?, 2);

    // Proven again while the certificate is read: the epoch moved under it.
    let other = gate
        .verified(&alice, "host", "api.shop.test", "https_well_known")
        .await?;
    assert_eq!(
        gate.approve(&alice, &other, &HOST_CLASSES, 4).await?.status,
        200
    );
    let task = held_observation(&gate, &alice, &other, "tls_certificate").await?;
    gate.prove(&alice, &other, "api.shop.test", "https_well_known")
        .await?;
    gate.release.notify_one();
    let late = task.await??;
    assert_eq!(late.refusal(), (409, "SITE_OBSERVATION_STALE".to_owned()));
    assert_eq!(gate.count(stale, &other).await?, 1);
    let read = gate
        .ask(&alice, "GET", &format!("{SITES}/{other}"), None)
        .await?;
    assert_eq!(
        read.text(&["site", "state"]),
        "verified",
        "the new proof stands"
    );

    let audit = gate.audit(&alice.account.workspace).await?;
    assert_eq!(
        audit
            .iter()
            .filter(|(decision, reason)| decision == "deny" && reason == "site_observation_stale")
            .count(),
        3,
        "{audit:?}"
    );
    gate.scratch.drop().await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn every_site_refusal_reaches_the_owner_with_its_code() -> Outcome {
    let (gate, alice, _bob) = start().await?;
    let sites_of = "SELECT count(*) FROM nv_asset_sites WHERE workspace_id = $1::uuid";

    // Bodies that are not a registration.
    for body in [
        String::new(),
        "not json".to_owned(),
        json!({ "kind": "server", "target": "a.test" }).to_string(),
        json!({ "kind": "host", "target": "a.test", "extra": 1 }).to_string(),
        json!({ "kind": "host" }).to_string(),
    ] {
        let refused = http(
            gate.plane,
            "POST",
            SITES,
            Some(alice.cookie.as_str()),
            Some(body.as_str()),
        )
        .await?;
        assert_eq!(
            refused.refusal(),
            (400, "SITE_REQUEST_INVALID".to_owned()),
            "{body}"
        );
    }
    let large = json!({ "kind": "host", "target": "x".repeat(5000) }).to_string();
    let refused = http(
        gate.plane,
        "POST",
        SITES,
        Some(alice.cookie.as_str()),
        Some(&large),
    )
    .await?;
    assert_eq!(refused.status, 413, "a body over 4 KiB: {:?}", refused.body);

    for (target, code) in [
        (String::new(), "SITE_TARGET_EMPTY"),
        (format!("{}.test", "a".repeat(250)), "SITE_TARGET_TOO_LONG"),
        ("u@a.test".to_owned(), "SITE_TARGET_USERINFO"),
        ("https://a.test/".to_owned(), "SITE_TARGET_PATH"),
        ("127.0.0.1".to_owned(), "SITE_TARGET_IP_LITERAL"),
        ("[::1]".to_owned(), "SITE_TARGET_IP_LITERAL"),
        ("::1".to_owned(), "SITE_TARGET_IP_LITERAL"),
        ("a.test:443".to_owned(), "SITE_TARGET_PORT"),
        ("*.a.test".to_owned(), "SITE_TARGET_WILDCARD"),
        ("a.test.".to_owned(), "SITE_TARGET_TRAILING_DOT"),
        ("a_b.test".to_owned(), "SITE_TARGET_CHARACTER"),
        ("a..test".to_owned(), "SITE_TARGET_LABEL_LENGTH"),
        ("-a.test".to_owned(), "SITE_TARGET_HYPHEN"),
        ("shop".to_owned(), "SITE_TARGET_SINGLE_LABEL"),
        ("a.1".to_owned(), "SITE_TARGET_TOP_LEVEL"),
        ("a.localhost".to_owned(), "SITE_TARGET_RESERVED"),
    ] {
        let refused = gate
            .ask(
                &alice,
                "POST",
                SITES,
                Some(&json!({ "kind": "host", "target": target })),
            )
            .await?;
        assert_eq!(refused.refusal(), (400, code.to_owned()), "{target}");
    }
    // As production is, a testing name is no site; a public one is.
    let lab = gate
        .on(
            gate.dark,
            "POST",
            SITES,
            Some(alice.cookie.as_str()),
            Some(&json!({ "kind": "host", "target": "a.test" })),
        )
        .await?;
    assert_eq!(lab.refusal(), (400, "SITE_TARGET_LAB_ONLY".to_owned()));
    assert_eq!(
        gate.count(sites_of, &alice.account.workspace).await?,
        0,
        "no refusal wrote a site"
    );
    let public = gate
        .on(
            gate.dark,
            "POST",
            SITES,
            Some(alice.cookie.as_str()),
            Some(&json!({ "kind": "host", "target": "shop.example.com" })),
        )
        .await?;
    assert_eq!(public.status, 201, "{:?}", public.body);

    let host = gate.register(&alice, "host", "www.shop.test").await?;
    let twice = gate
        .ask(
            &alice,
            "POST",
            SITES,
            Some(&json!({ "kind": "host", "target": "www.shop.test" })),
        )
        .await?;
    assert_eq!(twice.refusal(), (409, "SITE_EXISTS".to_owned()));
    let domain = gate.register(&alice, "domain", "shop.test").await?;
    let unfit = gate
        .ask(
            &alice,
            "POST",
            &format!("{SITES}/{domain}/challenge"),
            Some(&json!({ "method": "https_well_known" })),
        )
        .await?;
    assert_eq!(unfit.refusal(), (400, "SITE_METHOD_UNFIT".to_owned()));
    let unknown = gate
        .ask(
            &alice,
            "POST",
            &format!("{SITES}/{domain}/challenge"),
            Some(&json!({ "method": "ftp" })),
        )
        .await?;
    assert_eq!(unknown.refusal(), (400, "SITE_REQUEST_INVALID".to_owned()));

    // A pending site: nothing to monitor, nothing to verify yet.
    let pending = gate.approve(&alice, &host, &HOST_CLASSES, 2).await?;
    assert_eq!(pending.refusal(), (409, "SITE_NOT_VERIFIED".to_owned()));
    let pending = gate.observe(&alice, &host, "tls_certificate").await?;
    assert_eq!(
        pending.refusal(),
        (409, "SITE_OBSERVATION_NOT_VERIFIED".to_owned())
    );
    let pending = gate
        .ask(&alice, "POST", &format!("{SITES}/{host}/verify"), None)
        .await?;
    assert_eq!(
        pending.refusal(),
        (409, "SITE_CHALLENGE_REQUIRED".to_owned())
    );

    // Verdicts on one challenge: another token, an unreachable site, and, past its end, the right file.
    let verify = format!("{SITES}/{host}/verify");
    let issued = gate.issue(&alice, &host, "https_well_known").await?;
    let path = issued
        .text(&["instructions", "url"])
        .strip_prefix("https://www.shop.test")
        .ok_or("a URL on the site")?
        .to_owned();
    let mut other = site_scenario("www.shop.test");
    other.well_known.insert(path, "B".repeat(43));
    gate.sites.set("www.shop.test", other);
    let mismatch = gate.ask(&alice, "POST", &verify, None).await?;
    assert_eq!(
        mismatch.refusal(),
        (409, "SITE_VERIFICATION_MISMATCH".to_owned())
    );
    gate.sites.set(
        "www.shop.test",
        Scenario {
            unavailable: true,
            ..Scenario::default()
        },
    );
    let unreachable = gate.ask(&alice, "POST", &verify, None).await?;
    assert_eq!(
        unreachable.refusal(),
        (502, "SITE_VERIFICATION_UNAVAILABLE".to_owned())
    );
    gate.publish("www.shop.test", &issued)?;
    gate.sql(
        "UPDATE nv_asset_site_challenges SET issued_at = now() - interval '2 hours', expires_at = now() - interval '1 second'
          WHERE asset_id = $1::uuid AND consumed_at IS NULL",
        &host,
    )
    .await?;
    let expired = gate.ask(&alice, "POST", &verify, None).await?;
    assert_eq!(
        expired.refusal(),
        (409, "SITE_VERIFICATION_EXPIRED".to_owned())
    );
    let outcomes: Vec<(i32, Option<String>)> = {
        let mut owner = gate.scratch.owner().await?;
        let found = sqlx::query_as(
            "SELECT reads, outcome FROM nv_asset_site_challenges WHERE asset_id = $1::uuid ORDER BY issued_at",
        )
        .bind(&host)
        .fetch_all(&mut owner)
        .await?;
        owner.close().await?;
        found
    };
    assert_eq!(
        outcomes,
        [(2, Some("expired".to_owned()))],
        "read twice, and ended by its expiry without another read"
    );
    let read = gate
        .ask(&alice, "GET", &format!("{SITES}/{host}"), None)
        .await?;
    assert_eq!(
        read.text(&["site", "state"]),
        "pending",
        "no verdict but one proves a site"
    );

    // Terms out of range, or not terms at all.
    gate.prove(&alice, &host, "www.shop.test", "https_well_known")
        .await?;
    let policy = format!("{SITES}/{host}/policy");
    let terms = |classes: Value, interval: Value, budget: Value, lifetime: Value| json!({ "classes": classes, "intervalSeconds": interval, "dailyBudget": budget, "lifetimeSeconds": lifetime });
    for asked in [
        terms(json!(HOST_CLASSES), json!(60), json!(2), json!(86_400)),
        terms(json!(HOST_CLASSES), json!(604_801), json!(2), json!(86_400)),
        terms(json!(HOST_CLASSES), json!(3600), json!(0), json!(86_400)),
        terms(json!(HOST_CLASSES), json!(3600), json!(25), json!(86_400)),
        terms(json!(HOST_CLASSES), json!(3600), json!(2), json!(7_776_001)),
        terms(json!([]), json!(3600), json!(2), json!(86_400)),
        terms(
            json!(["tls_certificate", "tls_certificate"]),
            json!(3600),
            json!(2),
            json!(86_400),
        ),
    ] {
        let refused = gate.ask(&alice, "POST", &policy, Some(&asked)).await?;
        assert_eq!(
            refused.refusal(),
            (400, "SITE_POLICY_TERMS".to_owned()),
            "{asked}"
        );
    }
    for asked in [
        terms(json!(["port_scan"]), json!(3600), json!(2), json!(86_400)),
        terms(json!(HOST_CLASSES), json!(-1), json!(2), json!(86_400)),
        json!({ "classes": HOST_CLASSES }),
    ] {
        let refused = gate.ask(&alice, "POST", &policy, Some(&asked)).await?;
        assert_eq!(
            refused.refusal(),
            (400, "SITE_REQUEST_INVALID".to_owned()),
            "{asked}"
        );
    }
    let observe_invalid = gate
        .ask(
            &alice,
            "POST",
            &format!("{SITES}/{host}/observe"),
            Some(&json!({ "class": "port_scan" })),
        )
        .await?;
    assert_eq!(
        observe_invalid.refusal(),
        (400, "SITE_REQUEST_INVALID".to_owned())
    );

    // A budget of one a day: the second class waits for tomorrow.
    assert_eq!(
        gate.approve(&alice, &host, &HOST_CLASSES, 1).await?.status,
        200
    );
    assert_eq!(
        gate.observe(&alice, &host, "security_headers")
            .await?
            .status,
        200
    );
    let spent = gate.observe(&alice, &host, "tls_certificate").await?;
    assert_eq!(
        spent.refusal(),
        (429, "SITE_OBSERVATION_BUDGET_SPENT".to_owned())
    );

    // A policy past its life, then a proof past its seven days.
    assert_eq!(
        gate.approve(&alice, &host, &HOST_CLASSES, 4).await?.status,
        200
    );
    gate.sql(
        "UPDATE nv_asset_site_policies SET approved_at = now() - interval '2 hours', expires_at = now() - interval '1 second'
          WHERE asset_id = $1::uuid AND revoked_at IS NULL",
        &host,
    )
    .await?;
    let lapsed = gate.observe(&alice, &host, "tls_certificate").await?;
    assert_eq!(
        lapsed.refusal(),
        (409, "SITE_OBSERVATION_POLICY_EXPIRED".to_owned())
    );
    gate.sql(
        "UPDATE nv_asset_sites SET proven_at = now() - interval '2 days', verified_at = now() - interval '2 days', verified_until = now() - interval '1 second'
          WHERE asset_id = $1::uuid",
        &host,
    )
    .await?;
    let read = gate
        .ask(&alice, "GET", &format!("{SITES}/{host}"), None)
        .await?;
    assert_eq!(read.text(&["site", "state"]), "expired");
    let lapsed = gate.observe(&alice, &host, "tls_certificate").await?;
    assert_eq!(
        lapsed.refusal(),
        (409, "SITE_OBSERVATION_PROOF_EXPIRED".to_owned())
    );
    let lapsed = gate.approve(&alice, &host, &HOST_CLASSES, 4).await?;
    assert_eq!(lapsed.refusal(), (409, "SITE_NOT_VERIFIED".to_owned()));

    // What the probe cannot read is recorded as such, with nothing kept.
    let domain_policy = gate
        .verified(&alice, "host", "api.shop.test", "https_well_known")
        .await?;
    assert_eq!(
        gate.approve(&alice, &domain_policy, &HOST_CLASSES, 4)
            .await?
            .status,
        200
    );
    gate.sites.set(
        "api.shop.test",
        Scenario {
            unavailable: true,
            ..Scenario::default()
        },
    );
    let nothing = gate
        .observe(&alice, &domain_policy, "tls_certificate")
        .await?;
    assert_eq!(
        (
            nothing.status,
            nothing.text(&["state"]),
            nothing.at(&["result"])
        ),
        (200, "unavailable".to_owned(), &Value::Null)
    );
    assert_eq!(
        gate.count(
            "SELECT count(*) FROM nv_asset_site_observations WHERE asset_id = $1::uuid AND state = 'unavailable' AND result IS NULL",
            &domain_policy
        )
        .await?,
        1
    );

    // An id that is not a site's lowercase uuid names nothing.
    for id in [
        "not-a-uuid".to_owned(),
        host.to_uppercase(),
        format!("{host}x"),
    ] {
        let refused = gate
            .ask(&alice, "GET", &format!("{SITES}/{id}"), None)
            .await?;
        assert_eq!(
            refused.refusal(),
            (404, "ASSET_NOT_FOUND".to_owned()),
            "{id}"
        );
    }
    gate.scratch.drop().await
}

/// A site's rows as they stand, to compare before and after a refused change.
async fn snapshot(gate: &Gate, asset: &str) -> Result<String, Failure> {
    let mut owner = gate.scratch.owner().await?;
    let site: String = sqlx::query_scalar(
        "SELECT concat_ws('|', s.state, s.epoch, s.verified_until,
                (SELECT count(*) FROM nv_asset_site_challenges c WHERE c.asset_id = s.asset_id),
                (SELECT count(*) FROM nv_asset_site_policies p WHERE p.asset_id = s.asset_id),
                (SELECT count(*) FROM nv_asset_site_observations o WHERE o.asset_id = s.asset_id),
                (SELECT count(*) FROM nv_asset_audit a WHERE a.workspace_id = s.workspace_id))
           FROM nv_asset_sites s WHERE s.asset_id = $1::uuid",
    )
    .bind(asset)
    .fetch_one(&mut owner)
    .await?;
    owner.close().await?;
    Ok(site)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn another_workspace_and_a_signed_out_caller_change_nothing_at_a_site() -> Outcome {
    let (gate, alice, bob) = start().await?;
    let asset = gate.register(&alice, "host", HOST).await?;
    let issued = gate.issue(&alice, &asset, "https_well_known").await?;
    let alice_token = issued.text(&["instructions", "body"]);
    gate.publish(HOST, &issued)?;
    let proven = gate
        .ask(&alice, "POST", &format!("{SITES}/{asset}/verify"), None)
        .await?;
    assert_eq!(proven.status, 200);
    assert_eq!(
        gate.approve(&alice, &asset, &HOST_CLASSES, 4).await?.status,
        200
    );
    assert_eq!(
        gate.observe(&alice, &asset, "tls_certificate")
            .await?
            .status,
        200
    );
    let before = snapshot(&gate, &asset).await?;

    let one = format!("{SITES}/{asset}");
    let routes: [(&'static str, String, Option<Value>); 7] = [
        ("GET", one.clone(), None),
        ("DELETE", one.clone(), None),
        (
            "POST",
            format!("{one}/challenge"),
            Some(json!({ "method": "dns_txt" })),
        ),
        ("POST", format!("{one}/verify"), None),
        (
            "POST",
            format!("{one}/policy"),
            Some(
                json!({ "classes": ["tls_certificate"], "intervalSeconds": 3600, "dailyBudget": 1, "lifetimeSeconds": 3600 }),
            ),
        ),
        ("DELETE", format!("{one}/policy"), None),
        (
            "POST",
            format!("{one}/observe"),
            Some(json!({ "class": "tls_certificate" })),
        ),
    ];
    for (method, target, body) in &routes {
        let refused = gate.ask(&bob, method, target, body.as_ref()).await?;
        assert_eq!(
            refused.refusal(),
            (404, "ASSET_NOT_FOUND".to_owned()),
            "{method} {target}"
        );
    }
    let listed = gate.ask(&bob, "GET", SITES, None).await?;
    assert_eq!((listed.status, listed.at(&["sites"])), (200, &json!([])));

    // Signed out, or on a lapsed session: refused before anything is read.
    let mut owner = gate.scratch.owner().await?;
    let lapsed = value_of(None);
    session(
        &mut owner,
        &alice.account,
        &lapsed,
        &new_lineage(),
        Some("-1 minute"),
        "12 hours",
    )
    .await?;
    owner.close().await?;
    let register = json!({ "kind": "host", "target": "other.shop.test" });
    for (cookie, code) in [
        (None, "ACCOUNT_SIGNED_OUT"),
        (Some("not-a-session"), "ACCOUNT_SIGNED_OUT"),
        (Some(lapsed.as_str()), "ACCOUNT_REVERIFY"),
    ] {
        for (method, target, body) in routes
            .iter()
            .map(|(method, target, body)| (*method, target.clone(), body.clone()))
            .chain([
                ("GET", SITES.to_owned(), None),
                ("POST", SITES.to_owned(), Some(register.clone())),
            ])
        {
            let refused = gate
                .on(gate.plane, method, &target, cookie, body.as_ref())
                .await?;
            assert_eq!(
                refused.refusal(),
                (401, code.to_owned()),
                "{method} {target} with {cookie:?}"
            );
        }
    }
    assert_eq!(
        snapshot(&gate, &asset).await?,
        before,
        "nothing changed at alice's site"
    );

    // The same name in bob's workspace is bob's to prove: alice's token proves nothing there.
    let bobs = gate.register(&bob, "host", HOST).await?;
    let bob_issued = gate.issue(&bob, &bobs, "https_well_known").await?;
    let path = bob_issued
        .text(&["instructions", "url"])
        .strip_prefix(&format!("https://{HOST}"))
        .ok_or("a URL on the site")?
        .to_owned();
    let mut replayed = site_scenario(HOST);
    replayed.well_known.insert(path, alice_token);
    gate.sites.set(HOST, replayed);
    let refused = gate
        .ask(&bob, "POST", &format!("{SITES}/{bobs}/verify"), None)
        .await?;
    assert_eq!(
        refused.refusal(),
        (409, "SITE_VERIFICATION_MISMATCH".to_owned())
    );
    let alices = gate.ask(&alice, "GET", &one, None).await?;
    assert_eq!(alices.text(&["site", "state"]), "verified");
    gate.scratch.drop().await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_default_plane_reads_nothing() -> Outcome {
    const NAME: &str = "shop.example.com";
    let (gate, alice, _bob) = start().await?;
    let made = gate
        .on(
            gate.dark,
            "POST",
            SITES,
            Some(alice.cookie.as_str()),
            Some(&json!({ "kind": "domain", "target": NAME })),
        )
        .await?;
    assert_eq!(made.status, 201, "{:?}", made.body);
    let asset = made.text(&["site", "assetId"]);
    // The list says which deployment reads sites, so no owner is sent to publish for one that does not.
    for (plane, checks) in [(gate.dark, "off"), (gate.plane, "on")] {
        let listed = gate
            .on(plane, "GET", SITES, Some(alice.cookie.as_str()), None)
            .await?;
        assert_eq!(
            (listed.status, listed.text(&["checks"])),
            (200, checks.to_owned())
        );
    }
    let off = (409, "SITE_CHECKS_OFF".to_owned());
    let issued = gate
        .on(
            gate.dark,
            "POST",
            &format!("{SITES}/{asset}/challenge"),
            Some(alice.cookie.as_str()),
            Some(&json!({ "method": "dns_txt" })),
        )
        .await?;
    assert_eq!(issued.refusal(), off);
    assert_eq!(
        gate.count(
            "SELECT count(*) FROM nv_asset_site_challenges WHERE asset_id = $1::uuid",
            &asset
        )
        .await?,
        0,
        "no challenge nothing could verify"
    );
    // Issued by the lab's plane and published where its probe would find it: the default plane uses none of it up.
    let issued = gate.issue(&alice, &asset, "dns_txt").await?;
    gate.publish(NAME, &issued)?;
    let unread = gate
        .on(
            gate.dark,
            "POST",
            &format!("{SITES}/{asset}/verify"),
            Some(alice.cookie.as_str()),
            None,
        )
        .await?;
    assert_eq!(unread.refusal(), off);
    assert_eq!(
        gate.count(
            "SELECT count(*) FROM nv_asset_site_challenges WHERE asset_id = $1::uuid AND consumed_at IS NULL",
            &asset
        )
        .await?,
        1,
        "the challenge stays open"
    );
    let read = gate
        .on(
            gate.dark,
            "GET",
            &format!("{SITES}/{asset}"),
            Some(alice.cookie.as_str()),
            None,
        )
        .await?;
    assert_eq!(read.text(&["site", "state"]), "pending");

    // Proven through the lab's plane, observed through the default one: nothing is read.
    gate.prove(&alice, &asset, NAME, "dns_txt").await?;
    let approved = gate
        .on(
            gate.dark,
            "POST",
            &format!("{SITES}/{asset}/policy"),
            Some(alice.cookie.as_str()),
            Some(&json!({ "classes": ["dns_email_policy"], "intervalSeconds": 3600, "dailyBudget": 1, "lifetimeSeconds": 3600 })),
        )
        .await?;
    assert_eq!(approved.status, 200, "{:?}", approved.body);
    let observed = gate
        .on(
            gate.dark,
            "POST",
            &format!("{SITES}/{asset}/observe"),
            Some(alice.cookie.as_str()),
            Some(&json!({ "class": "dns_email_policy" })),
        )
        .await?;
    assert_eq!(observed.refusal(), off);
    assert_eq!(
        gate.count(
            "SELECT count(*) FROM nv_asset_site_observations WHERE asset_id = $1::uuid",
            &asset
        )
        .await?,
        0,
        "nothing admitted, so nothing charged to the day's budget"
    );
    gate.scratch.drop().await
}

/// Where an operator's approval says which sites are read, an owner of another
/// is told so before they are asked to publish anything, whatever they have
/// proven; and what is approved is read for that purpose and no other.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_site_outside_the_approval_is_never_read() -> Outcome {
    let (gate, alice, _bob) = start().await?;
    let off = (409, "SITE_CHECKS_OFF".to_owned());
    let ask = async |asset: &str, step: &str, body: Option<Value>| {
        let target = format!("{SITES}/{asset}/{step}");
        let cookie = Some(alice.cookie.as_str());
        gate.on(gate.approved, "POST", &target, cookie, body.as_ref())
            .await
    };
    let mut assets = Vec::new();
    for name in [APPROVED, "other.example.com"] {
        let asset = gate.register(&alice, "host", name).await?;
        // Proven, and its checks approved by its owner, through the lab's plane.
        gate.prove(&alice, &asset, name, "dns_txt").await?;
        let terms = json!({ "classes": HOST_CLASSES, "intervalSeconds": 3600, "dailyBudget": 4, "lifetimeSeconds": 86400 });
        assert_eq!(ask(&asset, "policy", Some(terms)).await?.status, 200);
        gate.sites.set(name, site_scenario(name));
        assets.push(asset);
    }
    let [named, other] = assets.as_slice() else {
        return Err("two sites".into());
    };
    let method = json!({ "method": "dns_txt" });
    let headers = json!({ "class": "security_headers" });
    for (step, body) in [
        ("challenge", Some(method.clone())),
        ("verify", None),
        ("observe", Some(headers.clone())),
    ] {
        assert_eq!(ask(other, step, body).await?.refusal(), off, "{step}");
    }
    assert_eq!(ask(named, "challenge", Some(method)).await?.status, 201);
    assert_eq!(ask(named, "observe", Some(headers)).await?.status, 200);
    let certificate = json!({ "class": "tls_certificate" });
    let unapproved = ask(named, "observe", Some(certificate)).await?;
    assert_eq!(unapproved.refusal(), off, "a class that was not approved");
    // The view offers only what would be read.
    let listed = gate
        .on(
            gate.approved,
            "GET",
            SITES,
            Some(alice.cookie.as_str()),
            None,
        )
        .await?;
    let offered: Vec<(String, String)> = listed
        .body
        .get("sites")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .flat_map(|site| {
            let target = site.get("target").and_then(Value::as_str);
            let checks = site.get("checks").and_then(Value::as_array);
            checks
                .into_iter()
                .flatten()
                .filter(|check| {
                    check.get("due") == Some(&json!(true))
                        || check.get("nextDue").is_some_and(Value::is_string)
                })
                .filter_map(move |check| {
                    let class = check.get("class").and_then(Value::as_str)?;
                    Some((target?.to_owned(), class.to_owned()))
                })
        })
        .collect();
    assert_eq!(
        offered,
        [(APPROVED.to_owned(), "security_headers".to_owned())]
    );
    gate.scratch.drop().await
}

/// More checks than a turn takes on, that this deployment may not read, never
/// keep it from the one it may.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_turn_is_not_filled_by_what_may_not_be_read() -> Outcome {
    // Eleven proven names, or the approved one, listed after them all, each scheduled for two classes and never read.
    const PROVEN: &str = "WITH made AS (
            INSERT INTO nv_asset_sites(asset_id, workspace_id, kind, target, state, verified_method, registered_by, verified_at, proven_at, verified_until)
            SELECT CASE name WHEN 'shop.example.com' THEN 'ffffffff-ffff-4fff-bfff-ffffffffffff'::uuid ELSE gen_random_uuid() END, $1::uuid, 'host', name, 'verified', 'dns_txt', $2::uuid, now(), now(), now() + interval '7 days' FROM unnest($3::text[]) name
            RETURNING asset_id)
        INSERT INTO nv_asset_site_policies(policy_id, workspace_id, asset_id, classes, interval_seconds, daily_budget, approved_by, expires_at, scheduled)
        SELECT gen_random_uuid(), $1::uuid, asset_id, ARRAY['tls_certificate', 'security_headers'], 3600, 24, $2::uuid, now() + interval '9 days', true FROM made";
    const READ: &str = "SELECT o.class || ' ' || s.target FROM nv_asset_site_observations o JOIN nv_asset_sites s USING (asset_id)";
    let (gate, alice, bob) = start().await?;
    let probe = Arc::new(Approved::over(gate.sites.clone())?);
    gate.sites.set(APPROVED, site_scenario(APPROVED));
    let plane = SitePlane::new(gate.core.clone(), Sites::new(probe, Policy::Customer));
    let mut owner = gate.scratch.owner().await?;
    let others: Vec<String> = (0..11).map(|n| format!("a{n}.example.org")).collect();
    for (who, names) in [(&alice, others), (&bob, vec![APPROVED.to_owned()])] {
        sqlx::query(PROVEN)
            .bind(&who.account.workspace)
            .bind(&who.account.principal)
            .bind(names)
            .execute(&mut owner)
            .await?;
    }
    assert_eq!((turn(&plane).await, turn(&plane).await), (1, 0));
    let read: Vec<String> = sqlx::query_scalar(READ).fetch_all(&mut owner).await?;
    assert_eq!(read, [format!("security_headers {APPROVED}")]);
    owner.close().await?;
    gate.scratch.drop().await
}

/// A policy its owner approved to be read on its own is, one turn after
/// another, with no session and no request; its proof goes on while its record
/// is published; and a plane that reads no site, or not this one, does nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_turn_reads_what_schedules_owe_and_keeps_their_proofs() -> Outcome {
    const ENDING: &str = "UPDATE nv_asset_sites SET proven_at = now() - interval '6 days', verified_at = now() - interval '6 days',
            verified_until = now() + interval '1 day', renewal_tried_at = NULL WHERE asset_id = $1::uuid";
    const LONG: &str = "SELECT count(*) FROM nv_asset_sites WHERE asset_id = $1::uuid AND verified_until > now() + interval '6 days'";
    const READ: &str =
        "SELECT count(*) FROM nv_asset_site_observations WHERE asset_id = $1::uuid AND scheduled";
    let (gate, alice, _bob) = start().await?;
    let over = |probe: Arc<dyn SiteProbe>| {
        SitePlane::new(gate.core.clone(), Sites::new(probe, Policy::LocalLab))
    };
    let plane = over(Arc::new(gate.sites.clone()));
    let elsewhere = over(Arc::new(Approved::over(gate.sites.clone())?));
    let asset = gate.register(&alice, "host", HOST).await?;
    gate.prove(&alice, &asset, HOST, "dns_txt").await?;
    let policy = async |scheduled: bool| {
        let terms = json!({
            "classes": HOST_CLASSES, "intervalSeconds": 3600, "dailyBudget": 4,
            "lifetimeSeconds": 7_776_000, "scheduled": scheduled
        });
        let path = format!("{SITES}/{asset}/policy");
        gate.ask(&alice, "POST", &path, Some(&terms)).await
    };
    assert_eq!(policy(false).await?.status, 200);
    assert_eq!(turn(&plane).await, 0, "approved to be read by hand");
    let approved = policy(true).await?;
    assert_eq!(
        approved.body.pointer("/site/policy/scheduled"),
        Some(&json!(true))
    );

    assert_eq!(
        turn(&elsewhere).await,
        0,
        "not a site that deployment may read"
    );
    let dark = SitePlane::new(gate.core.clone(), Sites::default());
    tokio::time::timeout(Duration::from_secs(1), run(dark)).await?;
    assert_eq!(gate.count(READ, &asset).await?, 0);

    // Both classes, once.
    assert_eq!(turn(&plane).await, 2);
    assert_eq!(turn(&plane).await, 0);
    assert_eq!(gate.count(READ, &asset).await?, 2);
    let shown = gate
        .ask(&alice, "GET", &format!("{SITES}/{asset}"), None)
        .await?;
    let checks = shown.body.pointer("/site/checks").and_then(Value::as_array);
    let said: Vec<(Option<&Value>, Option<&Value>, Option<&Value>)> = checks
        .into_iter()
        .flatten()
        .map(|check| {
            let last = check.get("lastAttempt");
            let of = |name: &str| last.and_then(|last| last.get(name));
            (check.get("class"), of("state"), of("scheduled"))
        })
        .collect();
    assert_eq!(
        said,
        [
            (
                Some(&json!("tls_certificate")),
                Some(&json!("recorded")),
                Some(&json!(true))
            ),
            (
                Some(&json!("security_headers")),
                Some(&json!("recorded")),
                Some(&json!(true))
            ),
        ]
    );

    // The record is still there, so the proof goes on; taken down, it does not.
    gate.sql(ENDING, &asset).await?;
    assert_eq!(turn(&plane).await, 1);
    assert_eq!(gate.count(LONG, &asset).await?, 1);
    gate.sites.set(HOST, Scenario::default());
    gate.sql(ENDING, &asset).await?;
    assert_eq!(
        (turn(&plane).await, turn(&plane).await),
        (1, 0),
        "one look, and then hours"
    );
    assert_eq!(gate.count(LONG, &asset).await?, 0);
    gate.scratch.drop().await
}

/// A finding's rule, class and severity, as the view says them.
fn judged(site: &Value) -> Vec<(String, String, String)> {
    site.get("findings")
        .and_then(Value::as_array)
        .map_or_else(Vec::new, |all| {
            all.iter()
                .map(|finding| {
                    let text = |key: &str| {
                        finding
                            .get(key)
                            .and_then(Value::as_str)
                            .unwrap_or_default()
                            .to_owned()
                    };
                    (text("rule"), text("class"), text("severity"))
                })
                .collect()
        })
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_sites_view_carries_its_latest_observations_and_their_findings() -> Outcome {
    let (gate, alice, _bob) = start().await?;
    // A certificate long expired, for every name under the lab's: never the wall clock's neighbourhood.
    let certificate = json!({
        "subject": "CN=www.shop.test", "issuer": "CN=Lab CA", "notBefore": "1999-01-01T00:00:00Z",
        "notAfter": "2000-01-01T00:00:00Z", "names": ["*.shop.test"],
    });
    let asset = gate.register(&alice, "host", HOST).await?;
    let issued = gate.issue(&alice, &asset, "https_well_known").await?;
    gate.publish(HOST, &issued)?;
    let mut scenario = site_scenario(HOST);
    let path = issued
        .text(&["instructions", "url"])
        .strip_prefix(&format!("https://{HOST}"))
        .ok_or("a URL on the site")?
        .to_owned();
    scenario
        .well_known
        .insert(path, issued.text(&["instructions", "body"]));
    scenario.certificate = Some(certificate);
    gate.sites.set(HOST, scenario);
    let proven = gate
        .ask(&alice, "POST", &format!("{SITES}/{asset}/verify"), None)
        .await?;
    assert_eq!(proven.status, 200, "{:?}", proven.body);
    assert_eq!(
        gate.approve(&alice, &asset, &HOST_CLASSES, 4).await?.status,
        200
    );
    let one = format!("{SITES}/{asset}");
    let before = gate.ask(&alice, "GET", &one, None).await?;
    assert_eq!(
        (
            before.at(&["site", "observations"]),
            before.at(&["site", "findings"])
        ),
        (&json!([]), &json!([])),
        "nothing observed, nothing judged"
    );

    let headers = gate.observe(&alice, &asset, "security_headers").await?;
    assert_eq!(headers.text(&["state"]), "recorded");
    assert_eq!(
        gate.observe(&alice, &asset, "tls_certificate")
            .await?
            .text(&["state"]),
        "recorded"
    );
    let read = gate.ask(&alice, "GET", &one, None).await?;
    assert_eq!(read.status, 200);
    let site = read.at(&["site"]).clone();
    let observations = site
        .get("observations")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    assert_eq!(
        observations
            .iter()
            .map(|seen| seen
                .get("class")
                .and_then(Value::as_str)
                .unwrap_or_default())
            .collect::<Vec<_>>(),
        ["security_headers", "tls_certificate"]
    );
    assert_eq!(
        observations.first().and_then(|seen| seen.get("result")),
        Some(headers.at(&["result"]))
    );
    assert_eq!(
        observations
            .get(1)
            .and_then(|seen| seen.get("result"))
            .and_then(|result| result.get("notAfter")),
        Some(&json!("2000-01-01T00:00:00Z"))
    );
    let owned = |rows: &[(&str, &str, &str)]| -> Vec<(String, String, String)> {
        rows.iter()
            .map(|(rule, class, severity)| {
                (
                    (*rule).to_owned(),
                    (*class).to_owned(),
                    (*severity).to_owned(),
                )
            })
            .collect()
    };
    assert_eq!(
        judged(&site),
        owned(&[
            ("certificate_expired", "tls_certificate", "high"),
            ("csp_missing", "security_headers", "low"),
            ("framing_unrestricted", "security_headers", "low"),
            ("nosniff_missing", "security_headers", "low"),
        ]),
        "the wildcard covers the host, and its HSTS is long enough"
    );
    assert_eq!(
        site.get("findings")
            .and_then(|all| all.get(0))
            .and_then(|first| first.get("evidence")),
        Some(&json!("notAfter 2000-01-01T00:00:00Z"))
    );
    let listed = gate.ask(&alice, "GET", SITES, None).await?;
    assert_eq!(
        listed.at(&["sites"]),
        &json!([site.clone()]),
        "the list carries the same site"
    );

    // Revoking the policy hides no fact already read; removing the site does.
    let revoked = gate
        .ask(&alice, "DELETE", &format!("{one}/policy"), None)
        .await?;
    assert_eq!(
        revoked.at(&["site", "findings"]),
        site.get("findings").unwrap_or(&Value::Null)
    );
    assert_eq!(
        revoked.at(&["site", "observations"]),
        site.get("observations").unwrap_or(&Value::Null)
    );
    assert_eq!(gate.ask(&alice, "DELETE", &one, None).await?.status, 200);
    let gone = gate.ask(&alice, "GET", &one, None).await?;
    assert_eq!(
        (
            gone.text(&["site", "state"]),
            gone.at(&["site", "observations"]),
            gone.at(&["site", "findings"])
        ),
        ("removed".to_owned(), &json!([]), &json!([]))
    );
    gate.scratch.drop().await
}

/// Starts a verification on the held plane.
fn held_verify(
    gate: &Gate,
    who: &Who,
    asset: &str,
) -> tokio::task::JoinHandle<Result<Reply, Failure>> {
    let (plane, cookie) = (gate.held, who.cookie.clone());
    let target = format!("{SITES}/{asset}/verify");
    tokio::spawn(async move { http(plane, "POST", &target, Some(cookie.as_str()), None).await })
}

/// What the sites of a list come to, by going through each of them.
fn counted(listed: &Reply) -> Value {
    let list = |of: &Value, key: &str| {
        of.get(key)
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default()
    };
    let is = |of: &Value, key: &str, value: &Value| of.get(key) == Some(value);
    let sites = list(&listed.body, "sites");
    let state = |state: &str| {
        sites
            .iter()
            .filter(|site| is(site, "state", &json!(state)))
            .count()
    };
    // Of each proven site under a policy that has not ended, the classes that the policy names.
    let allowed: Vec<(&Value, Value)> = sites
        .iter()
        .filter(|site| is(site, "state", &json!("verified")))
        .filter(|site| site.pointer("/policy/expired") == Some(&json!(false)))
        .flat_map(|site| {
            list(site.get("policy").unwrap_or(&Value::Null), "classes")
                .into_iter()
                .map(move |class| (site, class))
        })
        .collect();
    let of_class = |site: &Value, key: &str, class: &Value| -> Vec<Value> {
        let rows = list(site, key).into_iter();
        rows.filter(|row| row.get("class") == Some(class)).collect()
    };
    let current = |(site, class): &&(&Value, Value)| {
        of_class(site, "checks", class)
            .iter()
            .any(|check| is(check, "current", &json!(true)))
    };
    let seen = |(site, class): &&(&Value, Value)| !of_class(site, "observations", class).is_empty();
    let shown: Vec<Value> = allowed
        .iter()
        .filter(current)
        .flat_map(|(site, class)| of_class(site, "findings", class))
        .collect();
    let findings = ["high", "medium", "low"].map(|severity| {
        let count = shown
            .iter()
            .filter(|one| is(one, "severity", &json!(severity)))
            .count();
        json!({ "severity": severity, "count": count })
    });
    let findings: Vec<&Value> = findings
        .iter()
        .filter(|one| !is(one, "count", &json!(0)))
        .collect();
    json!({
        "sites": sites.len(), "proven": state("verified"), "ended": state("expired"),
        "pending": sites.len().saturating_sub(state("verified")).saturating_sub(state("expired")),
        "checksAllowed": allowed.len(), "checksCurrent": allowed.iter().filter(current).count(),
        "checksOld": allowed.iter().filter(|one| !current(one) && seen(one)).count(),
        "checksNever": allowed.iter().filter(|one| !current(one) && !seen(one)).count(),
        "findings": findings,
    })
}

/// Waits until the held probe has been asked for `reads` reads in all.
async fn asked(gate: &Gate, reads: usize) -> Outcome {
    for _ in 0..100 {
        if gate.reads.load(Ordering::SeqCst) >= reads {
            return Ok(());
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    Err(format!("the held probe was never asked for {reads} reads").into())
}

/// The reads and outcome of each of a site's challenges, oldest first.
async fn challenges(gate: &Gate, asset: &str) -> Result<Vec<(i32, Option<String>)>, Failure> {
    let mut owner = gate.scratch.owner().await?;
    let found = sqlx::query_as(
        "SELECT reads, outcome FROM nv_asset_site_challenges WHERE asset_id = $1::uuid ORDER BY issued_at",
    )
    .bind(asset)
    .fetch_all(&mut owner)
    .await?;
    owner.close().await?;
    Ok(found)
}

/// Another signed-in account, for a scenario that ends one's authority.
async fn another(gate: &Gate) -> Result<Who, Failure> {
    let mut owner = gate.scratch.owner().await?;
    let account = account(&mut owner).await?;
    let cookie = value_of(None);
    session(
        &mut owner,
        &account,
        &cookie,
        &new_lineage(),
        Some("10 minutes"),
        "12 hours",
    )
    .await?;
    owner.close().await?;
    Ok(Who { account, cookie })
}

/// A challenge's last read is made once, however many requests ask for it at
/// the same moment: each read is reserved before it is made, and one at a time.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_last_read_is_made_once_however_many_ask() -> Outcome {
    let (gate, alice, _bob) = start().await?;
    let host = gate.register(&alice, "host", HOST).await?;
    gate.issue(&alice, &host, "https_well_known").await?;
    gate.sites.set(HOST, site_scenario(HOST));
    gate.sql(
        "UPDATE nv_asset_site_challenges SET reads = 19 WHERE asset_id = $1::uuid",
        &host,
    )
    .await?;
    let asking: Vec<_> = (0..8).map(|_| held_verify(&gate, &alice, &host)).collect();
    asked(&gate, 1).await?;
    // Time for the seven others to be refused, or (as before 050) to read too.
    tokio::time::sleep(Duration::from_millis(1500)).await;
    let made = gate.reads.load(Ordering::SeqCst);
    gate.release.notify_waiters();
    let mut refusals = Vec::new();
    for one in asking {
        refusals.push(one.await??.refusal());
    }
    refusals.sort();
    assert_eq!(made, 1, "one read for eight requests: {refusals:?}");
    assert_eq!(
        challenges(&gate, &host).await?,
        [(20, Some("absent".to_owned()))]
    );
    // More ask than the process has places: one past them is refused there.
    let refused = [
        (409, "SITE_VERIFICATION_UNDER_WAY".to_owned()),
        (429, "SITE_READS_UNDER_WAY".to_owned()),
    ];
    assert_eq!(
        refusals.iter().filter(|one| refused.contains(one)).count(),
        7,
        "{refusals:?}"
    );
    assert!(refusals.contains(&(409, "SITE_VERIFICATION_ABSENT".to_owned())));
    gate.scratch.drop().await
}

/// A read that was made is counted even when its answer is never recorded.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_read_whose_record_fails_is_still_counted() -> Outcome {
    let (gate, alice, _bob) = start().await?;
    let host = gate.register(&alice, "host", HOST).await?;
    let issued = gate.issue(&alice, &host, "https_well_known").await?;
    gate.publish(HOST, &issued)?;
    let verifying = held_verify(&gate, &alice, &host);
    asked(&gate, 1).await?;
    // The site stays locked past the store's bound on one wait: nothing is recorded.
    let mut owner = gate.scratch.owner().await?;
    sqlx::raw_sql("BEGIN").execute(&mut owner).await?;
    sqlx::query("SELECT 1 FROM nv_asset_sites WHERE asset_id = $1::uuid FOR UPDATE")
        .bind(&host)
        .execute(&mut owner)
        .await?;
    gate.release.notify_waiters();
    assert_eq!(verifying.await??.status, 503);
    sqlx::raw_sql("ROLLBACK").execute(&mut owner).await?;
    owner.close().await?;
    assert_eq!(challenges(&gate, &host).await?, [(1, None)]);
    gate.scratch.drop().await
}

/// A name's reads are bounded by the day, whatever challenge or registration
/// asks for them: neither a new challenge nor the same name registered again
/// refills them. Another name of the workspace is still read.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_new_challenge_or_registration_does_not_refill_the_days_reads() -> Outcome {
    let (gate, alice, _bob) = start().await?;
    let host = gate.register(&alice, "host", HOST).await?;
    gate.sites.set(HOST, site_scenario(HOST));
    let verify = format!("{SITES}/{host}/verify");
    for _ in 0..3 {
        gate.issue(&alice, &host, "https_well_known").await?;
        for _ in 0..20 {
            let absent = gate.ask(&alice, "POST", &verify, None).await?;
            assert_eq!(
                absent.refusal(),
                (409, "SITE_VERIFICATION_ABSENT".to_owned())
            );
        }
    }
    let limit = (429, "SITE_VERIFICATION_LIMIT".to_owned());
    gate.issue(&alice, &host, "https_well_known").await?;
    let refused = gate.ask(&alice, "POST", &verify, None).await?;
    assert_eq!(refused.refusal(), limit, "a fourth challenge the same day");
    assert_eq!(
        challenges(&gate, &host).await?.last(),
        Some(&(0, None)),
        "nothing was read for it"
    );

    gate.ask(&alice, "DELETE", &format!("{SITES}/{host}"), None)
        .await?;
    let again = gate.register(&alice, "host", HOST).await?;
    gate.issue(&alice, &again, "https_well_known").await?;
    let refused = gate
        .ask(&alice, "POST", &format!("{SITES}/{again}/verify"), None)
        .await?;
    assert_eq!(refused.refusal(), limit, "the same name registered again");

    gate.verified(&alice, "host", "api.shop.test", "https_well_known")
        .await?;
    gate.sql(
        "UPDATE nv_asset_site_challenges SET last_read_at = last_read_at - interval '25 hours'
          WHERE workspace_id = (SELECT workspace_id FROM nv_asset_sites WHERE asset_id = $1::uuid)",
        &host,
    )
    .await?;
    let tomorrow = gate
        .ask(&alice, "POST", &format!("{SITES}/{again}/verify"), None)
        .await?;
    assert_eq!(
        tomorrow.refusal(),
        (409, "SITE_VERIFICATION_ABSENT".to_owned()),
        "the next day it is read again"
    );
    gate.scratch.drop().await
}

/// A challenge past its end asks for nothing to be read.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_expired_challenge_is_not_read() -> Outcome {
    let (gate, alice, _bob) = start().await?;
    let host = gate.register(&alice, "host", HOST).await?;
    let issued = gate.issue(&alice, &host, "https_well_known").await?;
    gate.publish(HOST, &issued)?;
    gate.sql(
        "UPDATE nv_asset_site_challenges SET issued_at = now() - interval '2 hours', expires_at = now() - interval '1 second'
          WHERE asset_id = $1::uuid",
        &host,
    )
    .await?;
    let late =
        tokio::time::timeout(Duration::from_secs(4), held_verify(&gate, &alice, &host)).await???;
    assert_eq!(
        late.refusal(),
        (409, "SITE_VERIFICATION_EXPIRED".to_owned())
    );
    assert_eq!(gate.reads.load(Ordering::SeqCst), 0, "nothing was read");
    assert_eq!(
        challenges(&gate, &host).await?,
        [(0, Some("expired".to_owned()))]
    );
    gate.scratch.drop().await
}

/// Authority that ends while a site is read gets nothing of the read: the
/// result is not kept, not shown and not a proof, and the audit names who asked.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn authority_that_ends_during_a_read_is_given_nothing() -> Outcome {
    let (gate, ..) = start().await?;
    let refused = (403, "ASSET_OWNER_ONLY".to_owned());
    let endings = [
        "UPDATE nv_identity_principals SET status = 'suspended' WHERE principal_id = $1::uuid",
        "DELETE FROM nv_account_workspace_members WHERE principal_id = $1::uuid",
    ];
    for ending in endings {
        let who = another(&gate).await?;
        let principal = who.account.principal.clone();
        let denied = "SELECT count(*) FROM nv_asset_audit WHERE actor_principal_id = $1::uuid AND decision = 'deny' AND reason LIKE '%\\_not\\_owner'";

        // An observation under way.
        let host = gate
            .verified(&who, "host", HOST, "https_well_known")
            .await?;
        assert_eq!(
            gate.approve(&who, &host, &HOST_CLASSES, 4).await?.status,
            200
        );
        let observing = held_observation(&gate, &who, &host, "tls_certificate").await?;
        gate.sql(ending, &principal).await?;
        gate.release.notify_waiters();
        let late = observing.await??;
        assert_eq!(late.refusal(), refused, "{ending}: {:?}", late.body);
        assert_eq!(late.at(&["result"]), &Value::Null);
        assert_eq!(
            gate.count(
                "SELECT count(*) FROM nv_asset_site_observations WHERE asset_id = $1::uuid AND state = 'stale' AND result IS NULL",
                &host
            )
            .await?,
            1,
            "{ending}: nothing kept"
        );
        assert_eq!(
            gate.count(denied, &principal).await?,
            1,
            "{ending}: audited"
        );

        // A verification under way.
        let who = another(&gate).await?;
        let principal = who.account.principal.clone();
        let host = gate.register(&who, "host", HOST).await?;
        let issued = gate.issue(&who, &host, "https_well_known").await?;
        gate.publish(HOST, &issued)?;
        let before = gate.reads.load(Ordering::SeqCst);
        let verifying = held_verify(&gate, &who, &host);
        asked(&gate, before.saturating_add(1)).await?;
        gate.sql(ending, &principal).await?;
        gate.release.notify_waiters();
        assert_eq!(verifying.await??.refusal(), refused, "{ending}");
        assert_eq!(
            gate.count(
                "SELECT count(*) FROM nv_asset_sites WHERE asset_id = $1::uuid AND state = 'pending' AND epoch = 1 AND verified_until IS NULL",
                &host
            )
            .await?,
            1,
            "{ending}: no proof was written"
        );
        assert_eq!(challenges(&gate, &host).await?, [(1, None)], "{ending}");
        assert_eq!(
            gate.count(denied, &principal).await?,
            1,
            "{ending}: audited"
        );
    }

    // Every session of the owner ended while the read was under way: still the
    // owner, so the result stands, but the ended session is not shown it.
    let who = another(&gate).await?;
    let host = gate
        .verified(&who, "host", HOST, "https_well_known")
        .await?;
    assert_eq!(
        gate.approve(&who, &host, &HOST_CLASSES, 4).await?.status,
        200
    );
    let observing = held_observation(&gate, &who, &host, "tls_certificate").await?;
    gate.sql(
        "UPDATE nv_identity_principals SET session_epoch = session_epoch + 1 WHERE principal_id = $1::uuid",
        &who.account.principal,
    )
    .await?;
    gate.release.notify_waiters();
    let late = observing.await??;
    assert_eq!(late.refusal(), (401, "ACCOUNT_SIGNED_OUT".to_owned()));
    assert_eq!(late.at(&["result"]), &Value::Null);
    assert_eq!(
        gate.count(
            "SELECT count(*) FROM nv_asset_site_observations WHERE asset_id = $1::uuid AND state = 'recorded'",
            &host
        )
        .await?,
        1
    );
    gate.scratch.drop().await
}

/// A policy or a proof that ends while a site is read ends the result with it,
/// as a revocation does.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_policy_or_proof_that_lapses_during_a_read_keeps_nothing() -> Outcome {
    let (gate, alice, _bob) = start().await?;
    let host = gate
        .verified(&alice, "host", HOST, "https_well_known")
        .await?;
    assert_eq!(
        gate.approve(&alice, &host, &HOST_CLASSES, 4).await?.status,
        200
    );
    for (class, lapse) in [
        (
            "tls_certificate",
            "UPDATE nv_asset_site_policies SET approved_at = now() - interval '2 hours', expires_at = now() - interval '1 second'
              WHERE asset_id = $1::uuid AND revoked_at IS NULL",
        ),
        (
            "security_headers",
            "UPDATE nv_asset_sites SET proven_at = now() - interval '2 days', verified_at = now() - interval '2 days', verified_until = now() - interval '1 second'
              WHERE asset_id = $1::uuid",
        ),
    ] {
        let observing = held_observation(&gate, &alice, &host, class).await?;
        gate.sql(lapse, &host).await?;
        gate.release.notify_waiters();
        assert_eq!(
            observing.await??.refusal(),
            (409, "SITE_OBSERVATION_STALE".to_owned()),
            "{class}"
        );
        assert_eq!(
            gate.count(
                "SELECT count(*) FROM nv_asset_site_observations WHERE asset_id = $1::uuid AND (state = 'recorded' OR result IS NOT NULL)",
                &host
            )
            .await?,
            0,
            "{class}"
        );
        // The policy stands again for the next case.
        gate.sql(
            "UPDATE nv_asset_site_policies SET expires_at = approved_at + interval '1 day' WHERE asset_id = $1::uuid AND revoked_at IS NULL",
            &host,
        )
        .await?;
    }
    gate.scratch.drop().await
}

/// Sites that answer slowly hold the reads' own places, never the plane's:
/// one read more is refused at once, uncounted, and every other route answers.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn slow_sites_never_hold_every_request() -> Outcome {
    let (gate, alice, bob) = start().await?;
    let carol = another(&gate).await?;
    let mut reading = Vec::new();
    for who in [&alice, &bob] {
        for host in ["one.shop.test", "two.shop.test", "three.shop.test"] {
            let asset = gate.register(who, "host", host).await?;
            gate.issue(who, &asset, "https_well_known").await?;
            gate.sites.set(host, site_scenario(host));
            reading.push(held_verify(&gate, who, &asset));
        }
    }
    asked(&gate, READS_AT_ONCE).await?;
    let host = gate.register(&carol, "host", HOST).await?;
    gate.issue(&carol, &host, "https_well_known").await?;
    gate.sites.set(HOST, site_scenario(HOST));
    // More than the plane has places for: none may wait for a site.
    let more: Vec<_> = (0..20).map(|_| held_verify(&gate, &carol, &host)).collect();
    let answered = tokio::time::timeout(Duration::from_secs(2), async {
        let mut refusals = Vec::new();
        for one in more {
            refusals.push(one.await??.refusal());
        }
        let listed = gate
            .on(gate.held, "GET", SITES, Some(carol.cookie.as_str()), None)
            .await?;
        Ok::<_, Failure>((refusals, listed.status))
    })
    .await??;
    let full = (429, "SITE_READS_UNDER_WAY".to_owned());
    assert_eq!(answered, (vec![full; 20], 200));
    assert_eq!(gate.reads.load(Ordering::SeqCst), READS_AT_ONCE);
    assert_eq!(
        challenges(&gate, &host).await?,
        [(0, None)],
        "nothing counted"
    );
    gate.release.notify_waiters();
    for one in reading {
        assert_eq!(
            one.await??.refusal(),
            (409, "SITE_VERIFICATION_ABSENT".to_owned())
        );
    }
    let after = held_verify(&gate, &carol, &host);
    asked(&gate, READS_AT_ONCE.saturating_add(1)).await?;
    gate.release.notify_waiters();
    assert_eq!(
        after.await??.refusal(),
        (409, "SITE_VERIFICATION_ABSENT".to_owned()),
        "a place came free"
    );
    gate.scratch.drop().await
}

/// What was tried of a class is read back a page at a time, by the site's
/// owner only; and a deployment that reads no site says no check is due.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_sites_checks_and_history_are_read_by_its_owner() -> Outcome {
    let (gate, alice, bob) = start().await?;
    let host = gate
        .verified(&alice, "host", HOST, "https_well_known")
        .await?;
    let one = format!("{SITES}/{host}");
    assert_eq!(
        gate.approve(&alice, &host, &HOST_CLASSES, 4).await?.status,
        200
    );
    let due = |reply: &Reply, path: &[&str]| -> Vec<Value> {
        reply
            .at(path)
            .get("checks")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .map(|check| json!([check.get("class"), check.get("due"), check.get("nextDue")]))
            .collect()
    };
    let (dark, on) = (
        gate.on(gate.dark, "GET", &one, Some(alice.cookie.as_str()), None)
            .await?,
        gate.ask(&alice, "GET", &one, None).await?,
    );
    assert_eq!(
        due(&on, &["site"]),
        [
            json!(["tls_certificate", true, null]),
            json!(["security_headers", true, null])
        ]
    );
    assert_eq!(
        due(&dark, &["site"]),
        [
            json!(["tls_certificate", false, null]),
            json!(["security_headers", false, null])
        ],
        "nothing would be read"
    );

    let body = json!({ "class": "tls_certificate" });
    let kept = gate
        .ask(&alice, "POST", &format!("{one}/observe"), Some(&body))
        .await?;
    assert_eq!(kept.status, 200, "{:?}", kept.body);
    let history = format!("{one}/observations");
    let page = gate
        .ask(
            &alice,
            "GET",
            &format!("{history}?class=tls_certificate&limit=1"),
            None,
        )
        .await?;
    assert_eq!(page.status, 200, "{:?}", page.body);
    let seen = page
        .at(&["observations"])
        .get(0)
        .cloned()
        .unwrap_or_default();
    assert_eq!(
        (
            seen.get("observationId"),
            seen.get("state"),
            seen.get("result"),
            page.at(&["nextCursor"])
        ),
        (
            Some(kept.at(&["observationId"])),
            Some(&json!("recorded")),
            Some(kept.at(&["result"])),
            &Value::Null
        )
    );
    for query in [
        "",
        "?class=open_ports",
        "?class=tls_certificate&limit=0",
        "?class=tls_certificate&limit=51",
        "?class=tls_certificate&before=yesterday",
        "?class=tls_certificate&class=tls_certificate",
        "?class=tls_certificate&workspace=x",
    ] {
        let refused = gate
            .ask(&alice, "GET", &format!("{history}{query}"), None)
            .await?;
        assert_eq!(
            refused.refusal(),
            (400, "SITE_REQUEST_INVALID".to_owned()),
            "{query}"
        );
    }
    let theirs = gate
        .ask(
            &bob,
            "GET",
            &format!("{history}?class=tls_certificate"),
            None,
        )
        .await?;
    assert_eq!(theirs.status, 404);
    let nobody = gate
        .on(
            gate.plane,
            "GET",
            &format!("{history}?class=tls_certificate"),
            None,
            None,
        )
        .await?;
    assert_eq!(nobody.refusal(), (401, "ACCOUNT_SIGNED_OUT".to_owned()));
    gate.scratch.drop().await
}

/// Runs the service itself with `settings` alone in its environment: which
/// halves it says it serves once it listens, or why it refused to start.
fn started(settings: &[(&str, &str)]) -> Result<Result<[bool; 2], String>, Failure> {
    let mut child = Command::new(env!("CARGO_BIN_EXE_nv-control-plane"))
        .env_clear()
        .env("NV_NATIVE_LISTEN", "127.0.0.1:0")
        .envs(settings.iter().copied())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()?;
    let lines = BufReader::new(child.stdout.take().ok_or("its output")?).lines();
    let mut said = Err("it said nothing".into());
    for line in lines {
        let line: Value = serde_json::from_str(&line?)?;
        let field = |name: &str| line.get("fields").and_then(|fields| fields.get(name));
        if let Some(problem) = field("problem").and_then(Value::as_str) {
            said = Ok(Err(problem.to_owned()));
        }
        if let Some(repositories) = field("serves_repositories") {
            said = Ok(Ok([
                repositories == true,
                field("serves_sites") == Some(&json!(true)),
            ]));
            child.kill()?;
            break;
        }
    }
    child.wait()?;
    said
}

/// The service starts with sites alone and no GitHub App named; a missing App
/// never turns repositories off by itself; and what a deployment serves is one
/// of three words, or it does not start.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_deployment_without_a_github_app_serves_sites_and_says_so() -> Outcome {
    let mut scratch = Scratch::new().await?;
    let (reader, writer) = (scratch.reader().await?, scratch.role(&ASSET_WRITES).await?);
    let sessions = [("NV_NATIVE_AUTHORITY_DATABASE_URL", reader.as_str())];
    let connected = [
        sessions[0],
        ("NV_NATIVE_ASSETS_DATABASE_URL", writer.as_str()),
    ];
    let serving = |value: &'static str| {
        [
            connected[0],
            connected[1],
            ("NV_NATIVE_ASSETS_SERVES", value),
        ]
    };
    tokio::task::block_in_place(|| -> Outcome {
        assert_eq!(started(&sessions)?, Ok([false, false]), "accounts alone");
        assert_eq!(started(&serving("sites"))?, Ok([false, true]));
        for settings in [
            connected.to_vec(),
            serving("repositories").to_vec(),
            serving("repositories,sites").to_vec(),
        ] {
            let refused = started(&settings)?;
            assert_eq!(
                refused,
                Err("NV_GITHUB_APP_ID is required where repositories are served".to_owned())
            );
        }
        for value in ["", "Sites", "sites,", "sites,repositories", "all"] {
            let refused = started(&serving(value))?;
            assert!(
                matches!(&refused, Err(problem) if problem.contains("must be sites, repositories")),
                "{value:?}: {refused:?}"
            );
        }
        let refused = started(&[sessions[0], ("NV_NATIVE_ASSETS_SERVES", "sites")])?;
        assert!(
            matches!(&refused, Err(problem) if problem.contains("needs NV_NATIVE_ASSETS_DATABASE_URL")),
            "{refused:?}"
        );
        // A lab's probe is refused in production whichever half is served.
        for value in ["sites", "repositories"] {
            for probe in ["fixture", "loopback"] {
                let mut settings = serving(value).to_vec();
                settings.extend([("NODE_ENV", "production"), ("NV_SITE_PROBE", probe)]);
                let refused = started(&settings)?;
                assert!(
                    matches!(&refused, Err(problem) if problem.starts_with("NV_SITE_PROBE is disabled")),
                    "{value} {probe}: {refused:?}"
                );
            }
        }
        // Public sites are read only where every setting of it is there, in production or not.
        let made = format!("/tmp/nv-sites-flow-{}", std::process::id());
        std::fs::write(&made, "a-secret-of-the-lab-of-32-letters")?;
        let whole = [
            ("NV_SITE_PROBE", "public"),
            ("NV_SITE_PUBLIC_PORT", "7820"),
            ("NV_SITE_PUBLIC_SECRET_FILE", made.as_str()),
            ("NV_SITE_PUBLIC_APPROVAL_FILE", made.as_str()),
        ];
        for mode in ["production", "development"] {
            for (left_out, says) in [
                (0, "NV_SITE_PUBLIC_PORT goes with NV_SITE_PROBE=public only"),
                (1, "NV_SITE_PUBLIC_PORT is required"),
                (2, "NV_SITE_PUBLIC_SECRET_FILE is required"),
                (3, "NV_SITE_PUBLIC_APPROVAL_FILE is required"),
                (4, "the approval of public site checks is refused"),
            ] {
                let mut settings = serving("sites").to_vec();
                settings.push(("NODE_ENV", mode));
                let kept = whole.iter().enumerate().filter(|(at, _)| *at != left_out);
                settings.extend(kept.map(|(_, setting)| *setting));
                let refused = started(&settings)?;
                assert!(
                    matches!(&refused, Err(problem) if problem.contains(says)),
                    "{mode} without {left_out}: {refused:?}"
                );
            }
        }
        std::fs::remove_file(&made)?;
        Ok(())
    })?;
    scratch.drop().await
}
