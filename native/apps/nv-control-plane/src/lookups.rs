//! Governed dependency lookups (NX-6, ADR-114 §2-§4).
//!
//! `POST /internal/scans/v1/{scan}/lookups`: the worker names a kind and
//! package identifiers, never a host, a path or a body. The plane holds the
//! identifiers to a grammar; the store judges the scan under its lease,
//! checks the asset's consent, refuses a package no manifest the plane read
//! for this attempt states ([`keep_declared`]) and charges the scan's quota,
//! in one transaction; and only then does the plane send the request it built
//! itself to one of an exact set of hosts, with no credentials or cookies,
//! following no redirect, within a deadline and a response bound. The answer
//! is the worker's only once it is recorded with the consent and the attempt
//! still standing. A definite answer is kept per workspace with its
//! provenance and served from there while fresh.

use std::collections::{HashMap, HashSet};
use std::time::Duration;

use axum::Json;
use axum::body::Bytes;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use http_body_util::{BodyExt, Full, Limited};
use hyper::Request;
use hyper_rustls::HttpsConnector;
use hyper_util::client::legacy::Client;
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::rt::TokioExecutor;
use nv_authority::asset::{Action, Stage};
use nv_authority_pg::StoreError;
use nv_authority_pg::assets::AssetStore;
use nv_authority_pg::dependencies::pypi_name;
use nv_authority_pg::lookups::{Answer, Asked, Manifest, Question, Recorded};
use nv_authority_pg::scans::Step;
use nv_github::codec::sha256_hex;
use serde_json::{Value, json};

use crate::assets::{Assets, finish, refuse, unavailable};
use crate::mint_correlation_id;
use crate::scans::{LEASE_SECONDS, held_step, lapsed, stopped, verdict, worker_lease};

/// The only hosts the plane asks (ADR-114 §3); the registries only under their own consent.
pub const HOSTS: [&str; 6] = [
    "api.osv.dev",
    "api.deps.dev",
    "api.first.org",
    "www.cisa.gov",
    "registry.npmjs.org",
    "pypi.org",
];
pub(crate) const AGENT: &str = "Nebulavisory-Audit/1.0";
/// A source's whole answer, KEV's catalogue included: well inside the route's
/// own timeout, so the charge before it and the record after it fit as well.
const DEADLINE: Duration = Duration::from_secs(7);
/// One worker request's bound: 250 package versions of the longest names.
pub const LOOKUP_LIMIT_BYTES: usize = 128 * 1024;
const HOUR: u32 = 3600;

/// One kind of question: its source, how many a scan may ask, how many
/// identifiers one names, the largest answer kept, and how long it is fresh.
struct Kind {
    name: &'static str,
    source: &'static str,
    quota: u32,
    most: usize,
    max_bytes: usize,
    ttl_seconds: u32,
}

/// The quotas are the engine's own bounds (audit-files.ts, licence-lookup.ts, exploit-intel.ts).
const KINDS: [Kind; 6] = [
    Kind {
        name: "osv_query",
        source: "osv",
        quota: 20,
        most: 250,
        max_bytes: 256 * 1024,
        ttl_seconds: 6 * HOUR,
    },
    Kind {
        name: "osv_record",
        source: "osv",
        quota: 160,
        most: 1,
        max_bytes: 256 * 1024,
        ttl_seconds: 6 * HOUR,
    },
    Kind {
        name: "licence",
        source: "deps_dev",
        quota: 600,
        most: 1,
        max_bytes: 128 * 1024,
        ttl_seconds: 24 * HOUR,
    },
    Kind {
        name: "epss",
        source: "epss",
        quota: 15,
        most: 80,
        max_bytes: 256 * 1024,
        ttl_seconds: 24 * HOUR,
    },
    Kind {
        name: "kev",
        source: "kev",
        quota: 1,
        most: 0,
        max_bytes: 8 * 1024 * 1024,
        ttl_seconds: 12 * HOUR,
    },
    Kind {
        name: "registry",
        source: "registry",
        quota: 120,
        most: 1,
        max_bytes: 1024,
        ttl_seconds: 24 * HOUR,
    },
];

/// The scan's quotas for the kinds a component is named by, for the owner's reads.
#[must_use]
pub fn quotas() -> nv_authority_pg::dependencies::Quotas {
    let quota = |name: &str| {
        KINDS
            .iter()
            .find(|kind| kind.name == name)
            .map_or(0, |kind| kind.quota)
    };
    nv_authority_pg::dependencies::Quotas {
        osv_query: quota("osv_query"),
        licence: quota("licence"),
        registry: quota("registry"),
    }
}

/// The outbound client: one per deployment that allows lookups.
#[derive(Clone)]
pub struct Lookups {
    client: Client<HttpsConnector<HttpConnector>, Full<Bytes>>,
    /// Test and development only: every request goes to this loopback origin,
    /// the host as the path's first segment. `main` refuses it in production.
    base: Option<String>,
}

impl std::fmt::Debug for Lookups {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Lookups")
            .field("base", &self.base)
            .finish_non_exhaustive()
    }
}

impl Lookups {
    /// A client for the exact hosts over https, or, given a loopback `base`
    /// (`http://127.0.0.1:port`), for that origin alone.
    ///
    /// # Errors
    ///
    /// The platform's roots cannot be read, or `base` is not a loopback http origin.
    pub fn new(base: Option<&str>) -> Result<Self, String> {
        if let Some(base) = base {
            // Read as a URI reads it: `http://127.0.0.1:1@example.com` is example.com.
            let uri = base.parse::<axum::http::Uri>().ok();
            let loopback = uri
                .as_ref()
                .and_then(axum::http::Uri::authority)
                .is_some_and(|origin| {
                    base == format!("http://{origin}")
                        && !origin.as_str().contains('@')
                        && origin.port_u16().is_some()
                        && matches!(origin.host(), "127.0.0.1" | "localhost" | "[::1]")
                });
            if !loopback {
                return Err("the lookup base must be a loopback http origin".to_owned());
            }
        }
        Ok(Self {
            client: Client::builder(TokioExecutor::new()).build(connector(base.is_some())?),
            base: base.map(str::to_owned),
        })
    }

    /// The address for `host` and `path`, only for a host of [`HOSTS`].
    #[must_use]
    pub fn target(&self, host: &str, path: &str) -> Option<String> {
        HOSTS.contains(&host).then(|| match &self.base {
            Some(base) => format!("{base}/{host}{path}"),
            None => format!("https://{host}{path}"),
        })
    }

    /// One request: no credentials or cookies, no redirect followed (the
    /// client follows none; a 3xx is an answer like any other), bounded.
    async fn send(&self, outbound: &Outbound, kind: &Kind) -> Result<(u16, Bytes), ()> {
        let url = self.target(outbound.host, &outbound.path).ok_or(())?;
        let mut request = Request::builder()
            .method(outbound.method)
            .uri(url)
            .header("accept", "application/json")
            .header("user-agent", AGENT);
        let body = match &outbound.body {
            Some(body) => {
                request = request.header("content-type", "application/json");
                Full::new(Bytes::from(body.clone()))
            }
            None => Full::new(Bytes::new()),
        };
        let request = request.body(body).map_err(|_| ())?;
        let exchange = async {
            let response = self.client.request(request).await.map_err(|_| ())?;
            let (parts, body) = response.into_parts();
            let bytes = Limited::new(body, kind.max_bytes)
                .collect()
                .await
                .map_err(|_| ())?
                .to_bytes();
            Ok((parts.status.as_u16(), bytes))
        };
        tokio::time::timeout(DEADLINE, exchange)
            .await
            .unwrap_or(Err(()))
    }
}

/// How this program reaches another over TLS, by the platform's roots; and
/// without it where the caller holds `http` to be an address of this host.
pub(crate) fn connector(http: bool) -> Result<HttpsConnector<HttpConnector>, String> {
    #[allow(deprecated)]
    let provider = rustls::crypto::ring::default_provider();
    let builder = hyper_rustls::HttpsConnectorBuilder::new()
        .with_provider_and_native_roots(provider)
        .map_err(|_| "the platform's roots cannot be read".to_owned())?;
    Ok(if http {
        builder.https_or_http().enable_http1().build()
    } else {
        builder.https_only().enable_http1().build()
    })
}

/// The deployment's lookups: `NV_DEPENDENCY_LOOKUPS` `1` allows them; a
/// loopback base (test and development) is refused in production.
///
/// # Errors
///
/// A malformed setting, or a base in production.
pub fn configured(
    enabled: Option<&str>,
    base: Option<&str>,
    production: bool,
) -> Result<Option<Lookups>, String> {
    if base.is_some() && production {
        return Err("NV_DEPENDENCY_LOOKUP_BASE is refused in production".to_owned());
    }
    match enabled {
        None => Ok(None),
        Some("1") => Lookups::new(base).map(Some),
        Some(_) => Err("NV_DEPENDENCY_LOOKUPS must be 1 when set".to_owned()),
    }
}

/// What there is to read of `paths` (blob ids and where the tree has them): one
/// path for each format a blob is named as. A repository may hold one text under
/// ten thousand names ("a1.csproj", "a2.csproj"), and it states the same under
/// each: read for every one, it would be copied and kept as often.
fn readings(paths: Vec<(String, String)>) -> Vec<(String, String)> {
    let mut read = HashSet::new();
    paths
        .into_iter()
        .filter(|(blob, path)| {
            nv_manifests::format(path)
                .is_some_and(|format| read.insert((blob.clone(), format.to_owned())))
        })
        .collect()
}

/// Reads the manifests and lockfiles among `texts` (blob ids and their texts,
/// just released to the attempt) and keeps the packages they state: what the
/// attempt's lookups may name. Called before the worker is given the texts,
/// so it cannot ask about a file before the plane has read it. Nothing is
/// read when the deployment allows no lookup.
///
/// # Errors
///
/// The store's: the texts are then not given, and the worker asks again.
pub(crate) async fn keep_declared(
    assets: &Assets,
    scan_id: &str,
    lease: &str,
    texts: &[(&str, &str)],
) -> Result<(), StoreError> {
    if assets.lookups.is_none() || texts.is_empty() {
        return Ok(());
    }
    let shas: Vec<String> = texts.iter().map(|(sha, _)| (*sha).to_owned()).collect();
    let Ok(paths) = assets.store.paths_of(scan_id, &shas).await? else {
        return Ok(());
    };
    let files = readings(paths);
    // One copy of each text that is read, whatever number of names it has.
    let texts: HashMap<String, String> = texts
        .iter()
        .filter(|(sha, _)| files.iter().any(|(blob, _)| blob == sha))
        .map(|(sha, text)| ((*sha).to_owned(), (*text).to_owned()))
        .collect();
    if texts.is_empty() {
        return Ok(());
    }
    // Off the runtime's own threads: a lockfile may be a megabyte.
    let read = tokio::task::spawn_blocking(move || {
        files
            .into_iter()
            .filter_map(|(blob_sha, path)| {
                let declared = nv_manifests::declared(&path, texts.get(&blob_sha)?)?;
                Some(Manifest {
                    path,
                    blob_sha,
                    names: declared.names.into_iter().collect(),
                    versions: declared.versions.into_iter().collect(),
                })
            })
            .collect::<Vec<_>>()
    })
    .await;
    match read {
        Ok(manifests) => assets
            .store
            .keep_manifests(scan_id, lease, manifests)
            .await
            .map(drop),
        // A reader that failed states nothing: its packages are asked about by no one.
        Err(error) => {
            tracing::warn!(%error, "a scan's manifests could not be read; their packages are not looked up");
            Ok(())
        }
    }
}

/// A charged lookup whose answer is not yet recorded. Dropped while it holds
/// one (the request cut by the route's timeout, or the plane stopping), it is
/// recorded `unavailable`: the worker had no answer, and the charge does not
/// read `asking` for ever.
struct Unrecorded(Option<(AssetStore, String, Answer, String)>);

impl Drop for Unrecorded {
    fn drop(&mut self) {
        if let (Some((store, lookup, answer, correlation)), Ok(runtime)) =
            (self.0.take(), tokio::runtime::Handle::try_current())
        {
            runtime.spawn(async move {
                // A refusal means the answer was recorded meanwhile. A store failure leaves the charge `asking`, which the
                // owner's read reports as unavailable, never as checked: said here, since no request is left to answer.
                if let Err(error) = store.record_lookup(&lookup, answer, &correlation).await {
                    tracing::warn!(?error, "a cut lookup could not be recorded as unavailable");
                }
            });
        }
    }
}

/// A request the plane built.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Outbound {
    pub method: &'static str,
    pub host: &'static str,
    pub path: String,
    pub body: Option<String>,
}

/// One identifier as the worker names it: a package (version or not) or a text.
#[derive(serde::Deserialize)]
#[serde(untagged)]
enum Identifier {
    Text(String),
    Package(Package),
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Package {
    ecosystem: String,
    name: String,
    version: Option<String>,
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Lookup {
    kind: String,
    identifiers: Vec<Identifier>,
}

/// Printable ASCII without spaces, and not a path's own segment: a name and a
/// version stand in a request's path.
fn printable(value: &str, max: usize) -> bool {
    (1..=max).contains(&value.len())
        && value.bytes().all(|b| (b'!'..=b'~').contains(&b))
        && !matches!(value, "." | "..")
}

pub(crate) fn is_advisory_id(id: &str) -> bool {
    let bytes = id.as_bytes();
    (3..=64).contains(&bytes.len())
        && bytes.first().is_some_and(u8::is_ascii_alphabetic)
        && bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

pub(crate) fn is_cve(id: &str) -> bool {
    let mut parts = id.splitn(3, '-');
    parts.next() == Some("CVE")
        && parts
            .next()
            .is_some_and(|year| year.len() == 4 && year.bytes().all(|b| b.is_ascii_digit()))
        && parts
            .next()
            .is_some_and(|n| (4..=7).contains(&n.len()) && n.bytes().all(|b| b.is_ascii_digit()))
}

/// encodeURIComponent's set: what the engine's own clients would send.
fn component(text: &str) -> String {
    text.bytes()
        .map(|b| {
            if b.is_ascii_alphanumeric() || b"-_.!~*'()".contains(&b) {
                char::from(b).to_string()
            } else {
                format!("%{b:02X}")
            }
        })
        .collect()
}

fn osv_ecosystem(ecosystem: &str) -> Option<&'static str> {
    Some(match ecosystem {
        "npm" => "npm",
        "pypi" => "PyPI",
        "go" => "Go",
        "maven" => "Maven",
        "packagist" => "Packagist",
        "rubygems" => "RubyGems",
        "cargo" => "crates.io",
        "nuget" => "NuGet",
        _ => return None,
    })
}

/// A package version an exact version names: no range, no inner space.
fn version_holds(version: Option<&str>) -> Option<&str> {
    version.filter(|v| printable(v, 128))
}

/// What the plane built for a worker's lookup.
struct Built {
    kind: &'static Kind,
    outbound: Outbound,
    subjects: Vec<String>,
    /// The packages the request names, each as a manifest must state it
    /// ([`Question::identities`]), in the order of the worker's identifiers.
    identities: Vec<(String, Option<String>)>,
}

impl Built {
    fn question(&self) -> Question {
        Question {
            kind: self.kind.name,
            source: self.kind.source,
            request_key: request_key(&self.outbound),
            subjects: self.subjects.clone(),
            identities: self.identities.clone(),
            quota: self.kind.quota,
            named_only: matches!(self.kind.name, "osv_record" | "epss"),
        }
    }
}

/// A package as a request names it, and as a manifest must state it.
fn identity(ecosystem: &str, name: &str, version: Option<&str>) -> (String, Option<String>) {
    (
        format!("{ecosystem}/{name}"),
        version.map(|version| nv_manifests::version_key(ecosystem, name, version)),
    )
}

/// The question and the request the plane builds for `lookup`, or `None`
/// when an identifier is out of the grammar or the bounds.
#[allow(clippy::too_many_lines)] // one arm per kind, each request beside its grammar
fn build(lookup: &Lookup) -> Option<Built> {
    let kind = KINDS.iter().find(|kind| kind.name == lookup.kind)?;
    let ids = &lookup.identifiers;
    if ids.len() > kind.most || (kind.most > 0 && ids.is_empty()) {
        return None;
    }
    let texts = || -> Option<Vec<&str>> {
        ids.iter()
            .map(|id| match id {
                Identifier::Text(text) => Some(text.as_str()),
                Identifier::Package(_) => None,
            })
            .collect()
    };
    let packages = || -> Option<Vec<&Package>> {
        ids.iter()
            .map(|id| match id {
                Identifier::Package(p) if printable(&p.name, 256) => Some(p),
                _ => None,
            })
            .collect()
    };
    let get = |host, path: String| Outbound {
        method: "GET",
        host,
        path,
        body: None,
    };
    let mut identities = Vec::new();
    let (outbound, subjects) = match kind.name {
        "osv_query" => {
            let mut queries = Vec::new();
            let mut subjects = Vec::new();
            for p in packages()? {
                let version = version_holds(p.version.as_deref())?;
                queries.push(json!({ "package": { "name": p.name, "ecosystem": osv_ecosystem(&p.ecosystem)? }, "version": version }));
                subjects.push(format!("{}/{}@{version}", p.ecosystem, p.name));
                identities.push(identity(&p.ecosystem, &p.name, Some(version)));
            }
            let body = json!({ "queries": queries }).to_string();
            (
                Outbound {
                    method: "POST",
                    host: "api.osv.dev",
                    path: "/v1/querybatch".to_owned(),
                    body: Some(body),
                },
                subjects,
            )
        }
        "osv_record" => {
            let id = *texts()?.first()?;
            if !is_advisory_id(id) {
                return None;
            }
            (
                get("api.osv.dev", format!("/v1/vulns/{id}")),
                vec![id.to_owned()],
            )
        }
        "licence" => {
            let p = *packages()?.first()?;
            let version = version_holds(p.version.as_deref())?;
            let system @ ("npm" | "pypi" | "go" | "maven" | "cargo" | "nuget" | "rubygems") =
                p.ecosystem.as_str()
            else {
                return None;
            };
            let name = if system == "pypi" {
                pypi_name(&p.name)
            } else {
                p.name.clone()
            };
            let version = if system == "go" && !version.starts_with('v') {
                format!("v{version}")
            } else {
                version.to_owned()
            };
            identities.push(identity(system, &name, Some(&version)));
            let path = format!(
                "/v3/systems/{system}/packages/{}/versions/{}",
                component(&name),
                component(&version)
            );
            (
                get("api.deps.dev", path),
                vec![format!("{system}/{name}@{version}")],
            )
        }
        "epss" => {
            let cves = texts()?;
            if !cves.iter().all(|cve| is_cve(cve)) {
                return None;
            }
            let path = format!("/data/v1/epss?cve={}&limit={}", cves.join(","), cves.len());
            (
                get("api.first.org", path),
                cves.iter().map(|cve| (*cve).to_owned()).collect(),
            )
        }
        "kev" => (
            get(
                "www.cisa.gov",
                "/sites/default/files/feeds/known_exploited_vulnerabilities.json".to_owned(),
            ),
            Vec::new(),
        ),
        "registry" => {
            let p = *packages()?.first()?;
            // One canonical subject, as the owner's read names it (PEP 503 for PyPI).
            let name = if p.ecosystem == "pypi" {
                pypi_name(&p.name)
            } else {
                p.name.clone()
            };
            let (host, path) = match p.ecosystem.as_str() {
                "npm" => (
                    "registry.npmjs.org",
                    match name.strip_prefix('@') {
                        Some(rest) => format!("/@{}", component(rest)),
                        None => format!("/{}", component(&name)),
                    },
                ),
                "pypi" => ("pypi.org", format!("/pypi/{}/json", component(&name))),
                _ => return None,
            };
            identities.push(identity(&p.ecosystem, &name, None));
            (
                Outbound {
                    method: "HEAD",
                    host,
                    path,
                    body: None,
                },
                vec![format!("{}/{name}", p.ecosystem)],
            )
        }
        _ => return None,
    };
    Some(Built {
        kind,
        outbound,
        subjects,
        identities,
    })
}

/// An OSV batch's answer for the packages the worker named: `null`, which
/// answers nothing, at the places of those that were not asked about; no
/// results at all when the answer is not one for each of the `asked`.
fn with_unasked(body: &str, asked: usize, unasked: &[usize]) -> String {
    let mut answer: Value = serde_json::from_str(body).unwrap_or_default();
    let whole = answer
        .get_mut("results")
        .and_then(Value::as_array_mut)
        .filter(|results| results.len() == asked);
    let Some(results) = whole else {
        return "{}".to_owned();
    };
    for &place in unasked {
        results.insert(place.min(results.len()), Value::Null);
    }
    answer.to_string()
}

/// The SHA-256 of what is sent: method, host, path and body.
fn request_key(outbound: &Outbound) -> String {
    sha256_hex(
        format!(
            "{} https://{}{}\n{}",
            outbound.method,
            outbound.host,
            outbound.path,
            outbound.body.as_deref().unwrap_or_default()
        )
        .as_bytes(),
    )
}

/// The advisory ids and aliases an OSV answer names, and the subjects it left incomplete.
fn named(kind: &Kind, subjects: &[String], body: &str) -> (Vec<String>, Vec<String>) {
    let Ok(value) = serde_json::from_str::<Value>(body) else {
        return (Vec::new(), subjects.to_vec());
    };
    let ids = |items: Option<&Value>| -> Vec<String> {
        items
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
            .filter(|id| is_advisory_id(id) || is_cve(id))
            .map(str::to_owned)
            .collect()
    };
    let mut answered = Vec::new();
    let mut incomplete = Vec::new();
    match kind.name {
        "osv_query" => {
            let results = value.get("results").and_then(Value::as_array);
            match results.filter(|results| results.len() == subjects.len()) {
                Some(results) => {
                    for (result, subject) in results.iter().zip(subjects) {
                        let vulns = result.get("vulns").and_then(Value::as_array);
                        // A result is an object, its `vulns` a list or absent: any other says nothing.
                        if !result.is_object() || (vulns.is_none() && result.get("vulns").is_some())
                        {
                            incomplete.push(subject.clone());
                            continue;
                        }
                        let listed: Vec<Value> = vulns
                            .into_iter()
                            .flatten()
                            .filter_map(|v| v.get("id").cloned())
                            .collect();
                        let found = ids(Some(&Value::Array(listed)));
                        if result.get("next_page_token").is_some()
                            || found.len() < vulns.map_or(0, Vec::len)
                        {
                            incomplete.push(subject.clone());
                        }
                        answered.extend(found);
                    }
                }
                None => incomplete = subjects.to_vec(),
            }
        }
        // Only the record asked for speaks of its id.
        "osv_record" => {
            let id = value.get("id").and_then(Value::as_str);
            if id.is_some() && id == subjects.first().map(String::as_str) {
                answered.extend(ids(Some(&json!([id]))));
                answered.extend(ids(value.get("aliases")));
            } else {
                incomplete = subjects.to_vec();
            }
        }
        _ => {}
    }
    answered.sort();
    answered.dedup();
    answered.truncate(8192);
    (answered, incomplete)
}

fn answer_of(
    kind: &Kind,
    subjects: &[String],
    status: &'static str,
    from_cache: bool,
    http: Option<(u16, &str, String, Option<String>)>,
) -> Answer {
    let (answered, incomplete) = match (&http, status) {
        (Some((_, body, _, _)), "checked") => named(kind, subjects, body),
        _ => (Vec::new(), Vec::new()),
    };
    Answer {
        status,
        from_cache,
        http_status: http.as_ref().map(|(code, ..)| *code),
        body_sha256: http.as_ref().map(|(_, _, sha, _)| sha.clone()),
        fetched_at: http.as_ref().and_then(|(_, _, _, at)| at.clone()),
        body: http.map(|(_, body, ..)| body.to_owned()),
        ttl_seconds: kind.ttl_seconds,
        incomplete,
        answered,
    }
}

/// `checked` (200), `unknown` (404: the source has no record), `rate_limited` (429), else `unavailable`.
fn status_of(code: u16) -> &'static str {
    match code {
        200 => "checked",
        404 => "unknown",
        429 => "rate_limited",
        _ => "unavailable",
    }
}

fn plain(status: &str, correlation: &str) -> Response {
    finish(
        Json(json!({ "status": status })).into_response(),
        correlation,
    )
}

/// The lookups route's handler.
#[allow(clippy::too_many_lines)] // one lookup's steps, in the order they run
pub(crate) async fn lookups(
    State(assets): State<Assets>,
    headers: HeaderMap,
    Path(scan_id): Path<String>,
    body: Bytes,
) -> Response {
    let correlation = mint_correlation_id();
    let lease = match worker_lease(&assets, &headers, &scan_id, &correlation) {
        Ok(lease) => lease,
        Err(response) => return response,
    };
    let lookup = serde_json::from_slice::<Lookup>(&body).ok();
    let Some((mut lookup, mut built)) = lookup.and_then(|one| build(&one).map(|b| (one, b))) else {
        return refuse(
            StatusCode::BAD_REQUEST,
            "SCAN_LOOKUP_INVALID",
            "The lookup is malformed.",
            &correlation,
        );
    };
    // A deployment that did not allow lookups asks no one (ADR-114 status),
    // but still answers only a lease it holds, judged as a heartbeat is.
    let Some(client) = assets.lookups.clone() else {
        return match held_step(&assets, &headers, &scan_id, None, &correlation).await {
            Ok(_) => plain("not_asked", &correlation),
            Err(response) => response,
        };
    };
    let ask = |question: Question| {
        let issuer = assets.issuer.to_string();
        assets.store.ask_lookup(
            &scan_id,
            &lease,
            LEASE_SECONDS,
            question,
            move |step: &Step| verdict(step, Stage::PreAction, Action::RunAnalysis, &issuer),
            &correlation,
        )
    };
    let mut asked = ask(built.question()).await;
    // An OSV batch goes on without the packages no manifest states: the rest are still answered.
    let mut unasked = Vec::new();
    if built.kind.name == "osv_query"
        && let Ok(Ok(Asked::Undeclared(places))) = &asked
        && places.len() < lookup.identifiers.len()
    {
        unasked.clone_from(places);
        let mut place = 0_usize..;
        lookup
            .identifiers
            .retain(|_| place.next().is_none_or(|at| !unasked.contains(&at)));
        if let Some(rest) = build(&lookup) {
            asked = ask(rest.question()).await;
            built = rest;
        }
    }
    let refused = |reason: &str| {
        finish(
            (
                StatusCode::UNPROCESSABLE_ENTITY,
                Json(json!({ "code": "SCAN_LOOKUP_REFUSED", "reason": reason })),
            )
                .into_response(),
            &correlation,
        )
    };
    let (lookup, cached) = match asked {
        Ok(Ok(Asked::Charged(lookup, cached))) => (lookup, cached),
        Ok(Ok(Asked::NotAsked)) => return plain("not_asked", &correlation),
        Ok(Ok(Asked::QuotaExhausted)) => return plain("quota_exhausted", &correlation),
        Ok(Ok(Asked::Undeclared(_))) => return refused("lookup_undeclared"),
        Ok(Ok(Asked::Refused(reason))) => return refused(reason),
        Ok(Ok(Asked::Stopped(reason))) => return stopped(reason, &correlation),
        Ok(Err(_)) => return lapsed(&correlation),
        Err(_) => return unavailable(&correlation),
    };
    let Built {
        kind,
        outbound,
        subjects,
        ..
    } = built;
    let mut unrecorded = Unrecorded(Some((
        assets.store.clone(),
        lookup.clone(),
        answer_of(kind, &subjects, "unavailable", false, None),
        correlation.clone(),
    )));
    let answer = match cached {
        Some(hit) => answer_of(
            kind,
            &subjects,
            status_of(hit.http_status),
            true,
            Some((
                hit.http_status,
                &hit.body,
                hit.body_sha256,
                Some(hit.fetched_at),
            )),
        ),
        None => match client.send(&outbound, kind).await {
            Ok((code, bytes)) => match String::from_utf8(bytes.to_vec()) {
                Ok(text) => {
                    let sha = sha256_hex(text.as_bytes());
                    answer_of(
                        kind,
                        &subjects,
                        status_of(code),
                        false,
                        Some((code, &text, sha, None)),
                    )
                }
                Err(_) => answer_of(kind, &subjects, "unavailable", false, None),
            },
            Err(()) => answer_of(kind, &subjects, "unavailable", false, None),
        },
    };
    let reply = json!({
        "status": answer.status,
        "fromCache": answer.from_cache,
        "statusCode": answer.http_status,
        "sha256": answer.body_sha256,
        "body": match (answer.status, &answer.body) {
            ("checked", Some(body)) if !unasked.is_empty() => Some(with_unasked(body, subjects.len(), &unasked)),
            ("checked" | "unknown", Some(body)) => Some(body.clone()),
            _ => None,
        },
    });
    let recorded = assets
        .store
        .record_lookup(&lookup, answer, &correlation)
        .await;
    // Left armed for a store that failed: the guard records the charge unavailable once this returns.
    if recorded.is_ok() {
        unrecorded.0 = None;
    }
    match recorded {
        Ok(Ok(Recorded::Kept)) => finish(Json(reply).into_response(), &correlation),
        // The consent went while the source was asked: the worker asks this source no more, and is told nothing it said.
        Ok(Ok(Recorded::Withdrawn)) => plain("not_asked", &correlation),
        Ok(Ok(Recorded::Late)) => lapsed(&correlation),
        // Ended meanwhile, as one stranded: what is recorded is that it was not answered.
        Ok(Err(_)) => plain("unavailable", &correlation),
        Err(_) => unavailable(&correlation),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn lookup(value: Value) -> Option<(&'static str, Outbound, Vec<String>)> {
        let parsed: Lookup = serde_json::from_value(value).ok()?;
        build(&parsed).map(|built| (built.kind.name, built.outbound, built.subjects))
    }

    /// The packages a lookup names, as a manifest must state them.
    fn named_as(value: Value) -> Vec<(String, Option<String>)> {
        serde_json::from_value(value)
            .ok()
            .and_then(|parsed: Lookup| build(&parsed))
            .map_or_default(|built| built.identities)
    }

    #[test]
    fn one_text_is_read_once_for_each_format_it_is_named_as() {
        let of = |blob: &str, path: &str| (blob.to_owned(), path.to_owned());
        let mut paths: Vec<_> = (0..10_000)
            .map(|n| of("a", &format!("src/part-{n}.csproj")))
            .collect();
        paths.extend([
            of("a", "Directory.Packages.props"),
            of("a", "lib/one.fsproj"),
            of("a", "requirements.txt"),
            of("a", "requirements-dev.txt"),
            of("a", "src/run.js"),
            of("b", "src/part-0.csproj"),
            of("b", "package.json"),
        ]);
        assert_eq!(
            readings(paths),
            [
                of("a", "src/part-0.csproj"),
                of("a", "Directory.Packages.props"),
                of("a", "requirements.txt"),
                of("b", "src/part-0.csproj"),
                of("b", "package.json"),
            ]
        );
    }

    #[test]
    fn a_package_is_asked_about_as_a_manifest_must_state_it() {
        let one = |kind: &str, ecosystem: &str, name: &str, version: &str| {
            named_as(
                json!({ "kind": kind, "identifiers": [{ "ecosystem": ecosystem, "name": name, "version": version }] }),
            )
        };
        let of =
            |name: &str, version: Option<&str>| vec![(name.to_owned(), version.map(str::to_owned))];
        // OSV is asked in the worker's spelling, deps.dev and PyPI in the canonical one.
        assert_eq!(
            one("osv_query", "pypi", "PyYAML", "5.3"),
            of("pypi/PyYAML", Some("pypi/pyyaml@5.3"))
        );
        assert_eq!(
            one("licence", "pypi", "PyYAML", "5.3"),
            of("pypi/pyyaml", Some("pypi/pyyaml@5.3"))
        );
        assert_eq!(
            one("licence", "go", "github.com/a/B", "1.2.3"),
            of("go/github.com/a/B", Some("go/github.com/a/b@1.2.3"))
        );
        assert_eq!(
            one("registry", "npm", "@types/node", "1"),
            of("npm/@types/node", None)
        );
        assert_eq!(
            named_as(json!({ "kind": "osv_record", "identifiers": ["GHSA-35jh-r3h4-6jhm"] })),
            Vec::new()
        );
    }

    #[test]
    fn a_batch_answers_nothing_about_the_packages_left_out_of_it() {
        let body = r#"{"results":[{"vulns":[{"id":"GHSA-35jh-r3h4-6jhm"}]},{}]}"#;
        assert_eq!(
            with_unasked(body, 2, &[0, 2]),
            r#"{"results":[null,{"vulns":[{"id":"GHSA-35jh-r3h4-6jhm"}]},null,{}]}"#
        );
        // Three results for two packages would answer for the wrong ones.
        for body in [r#"{"results":[{},{},{}]}"#, r#"{"results":{}}"#, "[]", "no"] {
            assert_eq!(with_unasked(body, 2, &[1]), "{}", "{body}");
        }
    }

    #[test]
    fn the_plane_builds_each_request_for_its_own_host() -> Result<(), Box<dyn std::error::Error>> {
        let (_, osv, subjects) = lookup(json!({ "kind": "osv_query", "identifiers": [{ "ecosystem": "npm", "name": "lodash", "version": "4.17.20" }] })).ok_or("built")?;
        assert_eq!(
            (osv.method, osv.host, osv.path.as_str()),
            ("POST", "api.osv.dev", "/v1/querybatch")
        );
        assert_eq!(
            osv.body.as_deref(),
            Some(
                r#"{"queries":[{"package":{"ecosystem":"npm","name":"lodash"},"version":"4.17.20"}]}"#
            )
        );
        assert_eq!(subjects, ["npm/lodash@4.17.20"]);
        let (_, licence, _) = lookup(json!({ "kind": "licence", "identifiers": [{ "ecosystem": "pypi", "name": "Zope.Interface", "version": "5.0" }] })).ok_or("built")?;
        assert_eq!(
            licence.path,
            "/v3/systems/pypi/packages/zope-interface/versions/5.0"
        );
        let (_, pypi, subjects) = lookup(json!({ "kind": "registry", "identifiers": [{ "ecosystem": "pypi", "name": "PyYAML" }] })).ok_or("built")?;
        assert_eq!(
            (pypi.path.as_str(), subjects.as_slice()),
            ("/pypi/pyyaml/json", ["pypi/pyyaml".to_owned()].as_slice()),
            "one canonical subject, whatever case the worker names it in"
        );
        let (_, scoped, _) = lookup(json!({ "kind": "registry", "identifiers": [{ "ecosystem": "npm", "name": "@types/node" }] })).ok_or("built")?;
        assert_eq!(
            (scoped.method, scoped.host, scoped.path.as_str()),
            ("HEAD", "registry.npmjs.org", "/@types%2Fnode")
        );
        let (_, epss, _) =
            lookup(json!({ "kind": "epss", "identifiers": ["CVE-2021-44906", "CVE-2021-23337"] }))
                .ok_or("built")?;
        assert_eq!(
            epss.path,
            "/data/v1/epss?cve=CVE-2021-44906,CVE-2021-23337&limit=2"
        );
        let (_, kev, subjects) =
            lookup(json!({ "kind": "kev", "identifiers": [] })).ok_or("built")?;
        assert_eq!((kev.host, subjects.len()), ("www.cisa.gov", 0));
        Ok(())
    }

    /// The owner's read says `unsupported` for exactly the ecosystems the plane never asks.
    #[test]
    fn each_kind_asks_about_the_ecosystems_the_read_says_it_does() {
        for ecosystem in [
            "npm",
            "pypi",
            "go",
            "maven",
            "packagist",
            "rubygems",
            "cargo",
            "nuget",
        ] {
            let package = json!([{ "ecosystem": ecosystem, "name": "a", "version": "1.0.0" }]);
            for kind in ["osv_query", "licence", "registry"] {
                assert_eq!(
                    lookup(json!({ "kind": kind, "identifiers": package })).is_some(),
                    nv_authority_pg::dependencies::asked_about(kind, ecosystem),
                    "{kind} {ecosystem}"
                );
            }
        }
    }

    #[test]
    fn identifiers_out_of_the_grammar_or_bounds_are_refused() {
        let many: Vec<Value> = (0..251)
            .map(|i| json!({ "ecosystem": "npm", "name": format!("p{i}"), "version": "1.0.0" }))
            .collect();
        for refused in [
            json!({ "kind": "osv_query", "identifiers": many }),
            json!({ "kind": "osv_query", "identifiers": [] }),
            json!({ "kind": "osv_query", "identifiers": [{ "ecosystem": "hex", "name": "a", "version": "1" }] }),
            json!({ "kind": "osv_query", "identifiers": [{ "ecosystem": "npm", "name": "a b", "version": "1" }] }),
            json!({ "kind": "osv_query", "identifiers": [{ "ecosystem": "npm", "name": "a", "version": "^1 || 2" }] }),
            json!({ "kind": "osv_query", "identifiers": [{ "ecosystem": "npm", "name": "a\u{7}", "version": "1" }] }),
            json!({ "kind": "osv_query", "identifiers": [{ "ecosystem": "npm", "name": "a", "version": "1", "url": "https://evil.example" }] }),
            json!({ "kind": "osv_record", "identifiers": ["GHSA-x/../../admin"] }),
            json!({ "kind": "osv_record", "identifiers": ["GHSA-a", "GHSA-b"] }),
            json!({ "kind": "epss", "identifiers": ["CVE-21-1"] }),
            json!({ "kind": "kev", "identifiers": ["anything"] }),
            json!({ "kind": "registry", "identifiers": [{ "ecosystem": "maven", "name": "a" }] }),
            json!({ "kind": "fetch", "identifiers": ["https://evil.example/"] }),
            json!({ "kind": "osv_query", "identifiers": [{ "ecosystem": "npm", "name": "x".repeat(257), "version": "1" }] }),
            json!({ "kind": "licence", "identifiers": [{ "ecosystem": "npm", "name": "..", "version": "1" }] }),
            json!({ "kind": "licence", "identifiers": [{ "ecosystem": "npm", "name": "a", "version": ".." }] }),
            json!({ "kind": "registry", "identifiers": [{ "ecosystem": "npm", "name": "." }] }),
        ] {
            assert!(lookup(refused.clone()).is_none(), "{refused}");
        }
    }

    #[test]
    fn only_the_six_hosts_are_ever_addressed() -> Result<(), Box<dyn std::error::Error>> {
        let lookups = Lookups::new(None)?;
        assert_eq!(
            lookups.target("api.osv.dev", "/v1/querybatch").as_deref(),
            Some("https://api.osv.dev/v1/querybatch")
        );
        for host in [
            "evil.example",
            "api.osv.dev.evil.example",
            "127.0.0.1",
            "API.OSV.DEV",
            "",
        ] {
            assert!(lookups.target(host, "/").is_none(), "{host}");
        }
        let local = Lookups::new(Some("http://127.0.0.1:9"))?;
        assert_eq!(
            local.target("pypi.org", "/pypi/a/json").as_deref(),
            Some("http://127.0.0.1:9/pypi.org/pypi/a/json")
        );
        assert!(local.target("evil.example", "/").is_none());
        for base in [
            "https://127.0.0.1:9",
            "http://example.com",
            "http://127.0.0.1:9/x",
            "http://127.0.0.1:1@example.com",
            "http://user@127.0.0.1:9",
            "http://127.0.0.1",
            "http://127.0.0.1:9/",
            "http://127.0.0.1:9?x",
            "http://localhost:9#x",
            "HTTP://127.0.0.1:9",
        ] {
            assert!(Lookups::new(Some(base)).is_err(), "{base}");
        }
        for base in ["http://localhost:9", "http://[::1]:9"] {
            assert!(Lookups::new(Some(base)).is_ok(), "{base}");
        }
        Ok(())
    }

    #[test]
    fn a_source_is_given_up_on_before_the_route_cuts_the_request() {
        // The charge before and the record after need their time too.
        assert!(DEADLINE + Duration::from_secs(2) < crate::Limits::DEFAULT.request_timeout);
        // And a charge is ended as stranded only once no request can still answer it.
        assert!(
            Duration::from_secs(nv_authority_pg::lookups::STRANDED_SECONDS.into())
                > crate::Limits::DEFAULT.request_timeout
        );
    }

    #[test]
    fn a_loopback_base_is_refused_in_production() -> Result<(), Box<dyn std::error::Error>> {
        assert!(configured(None, None, true)?.is_none());
        assert!(configured(Some("1"), None, true)?.is_some());
        assert!(configured(Some("1"), Some("http://127.0.0.1:9"), true).is_err());
        assert!(configured(None, Some("http://127.0.0.1:9"), true).is_err());
        assert!(configured(Some("1"), Some("http://127.0.0.1:9"), false)?.is_some());
        assert!(configured(Some("yes"), None, false).is_err());
        Ok(())
    }

    #[test]
    fn an_osv_answer_names_its_ids_and_its_unfinished_pages() {
        let kind = &KINDS[0];
        let subjects = ["npm/a@1".to_owned(), "npm/b@1".to_owned()];
        let body = r#"{"results":[{"vulns":[{"id":"GHSA-aaaa-bbbb-cccc"},{"id":"bad id"}]},{"vulns":[{"id":"MAL-2024-1"}],"next_page_token":"t"}]}"#;
        let (answered, incomplete) = named(kind, &subjects, body);
        assert_eq!(answered, ["GHSA-aaaa-bbbb-cccc", "MAL-2024-1"]);
        assert_eq!(incomplete, subjects);
        for unread in [
            r#"{"results":[]}"#,
            r#"{"results":[null,{"vulns":"none"}]}"#,
            r#"{"results":[{"vulns":null},[]]}"#,
            r#"{"results":[{"vulns":{}},7]}"#,
            "not json",
        ] {
            assert_eq!(
                named(kind, &subjects, unread),
                (Vec::new(), subjects.to_vec()),
                "{unread}"
            );
        }
        // What a source leaves out is that it holds none.
        assert_eq!(
            named(kind, &subjects, r#"{"results":[{},{"vulns":[]}]}"#),
            (Vec::new(), Vec::new())
        );
        let asked = ["GHSA-xvch-5gv4-984h".to_owned()];
        let body = r#"{"id":"GHSA-xvch-5gv4-984h","aliases":["CVE-2021-44906","not an id!"]}"#;
        assert_eq!(
            named(&KINDS[1], &asked, body),
            (
                vec![
                    "CVE-2021-44906".to_owned(),
                    "GHSA-xvch-5gv4-984h".to_owned()
                ],
                Vec::new()
            )
        );
        // Another record, or none, says nothing of the one asked for.
        for other in [
            r#"{"id":"GHSA-0000-0000-0000","aliases":["CVE-2021-44906"]}"#,
            r#"{"aliases":["CVE-2021-44906"]}"#,
            "{}",
        ] {
            assert_eq!(
                named(&KINDS[1], &asked, other),
                (Vec::new(), asked.to_vec()),
                "{other}"
            );
        }
        assert_eq!(
            [
                status_of(200),
                status_of(404),
                status_of(429),
                status_of(302),
                status_of(500)
            ],
            [
                "checked",
                "unknown",
                "rate_limited",
                "unavailable",
                "unavailable"
            ]
        );
    }
}
