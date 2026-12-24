//! The site verification capability (NX-6 continuation, mission §6): the one
//! place the plane reads what a site publishes, for a control challenge or an
//! approved passive observation.
//!
//! [`SiteProbe`] is the boundary, with four implementations a deployment
//! chooses between (`crate::sites::configured`, `crate::sites::public`):
//!
//! - [`Disabled`], every deployment's default: every read answers that
//!   nothing could be read, and nothing touches a network.
//! - [`Fixture`]: in-process scenarios keyed by a site's canonical name, for
//!   tests and the local slice. Given a file, it reads its scenarios from
//!   there at each probe, so a lab publishes a token by writing the file.
//! - [`Loopback`]: a local lab's fixture server on `127.0.0.1` at one port,
//!   over plain HTTP, the site's name in the `Host` header. It connects to
//!   nothing else.
//!
//! - [`Public`]: the public site prober, another process, for the names an
//!   operator's approval lists. No deployment here has it (ADR-121).
//!
//! No resolver or client for public addresses exists in this process.
//!
//! Whatever stands behind the boundary, [`challenge`] and [`observe`] hold
//! each read to [`DEADLINE`] and to a size, take a redirect as nothing read
//! (no redirect is followed, and none proves control), read a challenge only
//! at `site::location`, and keep of an observation a bounded object of
//! allow-listed facts.

use std::collections::BTreeMap;
use std::io::Read as _;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::{Arc, RwLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use axum::body::Bytes;
use axum::http::header::{HOST, USER_AGENT};
use http_body_util::{BodyExt, Full, Limited};
use hyper::Request;
use hyper_util::client::legacy::Client;
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::rt::TokioExecutor;
use nv_authority::public_read::{
    Approval, Ask, Failure, READ_PATH, Read, Reply, SEAL_HEADER, Sealed, is_sealed, seal,
};
use nv_authority::session::Instant;
pub use nv_authority::site::SECURITY_HEADERS;
use nv_authority::site::{self, Answer, Class, Evidence, Method};
use nv_authority_pg::site_findings::covers;
use nv_authority_pg::sites::{MAX_RESULT_BYTES, Observed};
use nv_github::codec;
use serde_json::{Map, Value, json};

/// How long one read may take, its connection included: well inside the
/// route's own timeout, so the store's steps around it fit as well.
pub const DEADLINE: Duration = Duration::from_secs(5);

/// The most TXT records one name may answer with.
pub const MAX_TXT_RECORDS: usize = 16;

/// The most bytes the TXT records of one name, or a file, may hold.
pub const MAX_READ_BYTES: usize = 4096;

/// The most bytes a fixture file of scenarios may hold.
pub const MAX_FIXTURE_BYTES: u64 = 64 * 1024;

/// The longest text kept of one observed fact.
const MAX_FACT_BYTES: usize = 512;

/// The most names kept of a certificate.
const MAX_NAMES: usize = 16;

/// The certificate facts an observation keeps, beside its names.
const CERTIFICATE_FACTS: [&str; 4] = ["subject", "issuer", "notBefore", "notAfter"];

/// What a local lab's fixture server is asked for besides the site's own paths.
const LAB_TXT_PATH: &str = "/.nv-lab/txt/";
const LAB_CERTIFICATE_PATH: &str = "/.nv-lab/certificate";
const AGENT: &str = "Nebulavisory-Site-Probe/1.0";

/// A read under way.
pub type Probe<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// An HTTP answer as read, never followed anywhere.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Fetched {
    pub status: u16,
    /// Names in lowercase.
    pub headers: Vec<(String, String)>,
    /// `None` when the body was longer than [`MAX_READ_BYTES`] or could not be read.
    pub body: Option<Vec<u8>>,
}

/// The verification capability's reads. Each one is for the site `host` (its
/// canonical name) and reaches nothing but what it names.
pub trait SiteProbe: Send + Sync + std::fmt::Debug {
    /// Whether this deployment reads sites at all. Where it does not, the site
    /// routes ask no owner to publish what nothing would ever look for.
    fn reads(&self) -> bool {
        true
    }

    /// Which sites it may read, and for what, where that is an operator's to
    /// say. A lab's probe has none: it reads whatever its scenarios hold.
    fn approval(&self) -> Option<&Approval> {
        None
    }

    /// The TXT strings published at exactly `name` (each record's strings joined).
    fn txt<'a>(&'a self, host: &'a str, name: &'a str) -> Probe<'a, Answer>;

    /// `GET https://{host}{path}`, no redirect followed: `None` when nothing answered.
    fn get<'a>(&'a self, host: &'a str, path: &'a str) -> Probe<'a, Option<Fetched>>;

    /// The facts of the certificate `host` presents: `None` when it could not be read.
    fn certificate<'a>(&'a self, host: &'a str) -> Probe<'a, Option<Value>>;
}

async fn within<T>(read: Probe<'_, T>, otherwise: T) -> T {
    tokio::time::timeout(DEADLINE, read)
        .await
        .unwrap_or(otherwise)
}

/// The answer, or unavailable when it holds more records or bytes than a read may.
#[must_use]
pub fn bounded(answer: Answer) -> Answer {
    match answer {
        Answer::Found(values)
            if values.len() > MAX_TXT_RECORDS
                || values.iter().map(Vec::len).sum::<usize>() > MAX_READ_BYTES =>
        {
            Answer::Unavailable
        }
        other => other,
    }
}

/// What a challenge's file read shows: its body, its absence, or nothing.
#[must_use]
pub fn file_answer(fetched: Option<Fetched>) -> Answer {
    match fetched {
        Some(Fetched {
            status: 200,
            body: Some(body),
            ..
        }) => Answer::Found(vec![body]),
        Some(Fetched {
            status: 404 | 410, ..
        }) => Answer::Absent,
        // A redirect, an error, a body over the bound: nothing was read.
        _ => Answer::Unavailable,
    }
}

/// Reads the challenge `challenge_id` of `target` where `site::location`
/// puts it, by its own method, and nowhere else.
pub async fn challenge(
    probe: &dyn SiteProbe,
    method: Method,
    target: &str,
    challenge_id: &str,
) -> Evidence {
    let location = site::location(method, target, challenge_id);
    let answer = match method {
        Method::DnsTxt => within(probe.txt(target, &location), Answer::Unavailable).await,
        Method::HttpsWellKnown => match location.strip_prefix(&format!("https://{target}")) {
            Some(path) if path.starts_with(site::WELL_KNOWN_PATH) => {
                file_answer(within(probe.get(target, path), None).await)
            }
            _ => Answer::Unavailable,
        },
    };
    Evidence {
        method,
        location,
        answer: bounded(answer),
    }
}

/// Observes `class` of `target`, its own name only: a bounded object of the
/// allow-listed facts, or unavailable when they could not be read.
pub async fn observe(probe: &dyn SiteProbe, class: Class, target: &str) -> Observed {
    let result = match class {
        Class::TlsCertificate => within(probe.certificate(target), None)
            .await
            .and_then(|facts| certificate_facts(&facts, target)),
        Class::DnsEmailPolicy => {
            let dmarc = format!("_dmarc.{target}");
            let (spf, dmarc) = tokio::join!(
                within(probe.txt(target, target), Answer::Unavailable),
                within(probe.txt(target, &dmarc), Answer::Unavailable)
            );
            email_policy(&bounded(spf), &bounded(dmarc))
        }
        Class::SecurityHeaders => within(probe.get(target, "/"), None)
            .await
            .map(|fetched| security_headers(&fetched)),
    };
    match result {
        Some(value) if value.to_string().len() <= MAX_RESULT_BYTES => Observed::Recorded(value),
        _ => Observed::Unavailable,
    }
}

/// At most `max` bytes of `text`, cut at a character's edge. A NUL, which
/// `jsonb` cannot hold, is kept as U+FFFD, like bytes that were not text.
fn clip(text: &str, max: usize) -> String {
    text.replace('\0', "\u{FFFD}")
        .char_indices()
        .take_while(|(at, c)| at.saturating_add(c.len_utf8()) <= max)
        .map(|(_, c)| c)
        .collect()
}

/// Whether [`clip`] keeps all of `text`, as it was sent: neither longer than
/// what is kept, nor holding a part that could not be read as text.
fn kept_whole(text: &str) -> bool {
    text.len() <= MAX_FACT_BYTES && !text.contains(['\0', '\u{FFFD}'])
}

/// `result` with `cut`, the names of the facts kept only in part, when any
/// was: a rule must not read the part kept as the whole (ADR-118).
fn with_cut(mut result: Map<String, Value>, cut: &[&str]) -> Value {
    if !cut.is_empty() {
        result.insert("cut".to_owned(), json!(cut));
    }
    Value::Object(result)
}

/// The published SPF and DMARC records: unavailable when either name could not be read.
#[must_use]
pub fn email_policy(spf: &Answer, dmarc: &Answer) -> Option<Value> {
    let records = |answer: &Answer, tag: &[u8]| -> Option<Vec<String>> {
        match answer {
            Answer::Unavailable => None,
            Answer::Absent => Some(Vec::new()),
            Answer::Found(values) => Some(
                values
                    .iter()
                    .filter(|value| {
                        value
                            .get(..tag.len())
                            .is_some_and(|head| head.eq_ignore_ascii_case(tag))
                    })
                    .map(|value| String::from_utf8_lossy(value).into_owned())
                    .collect(),
            ),
        }
    };
    let mut kept = Map::new();
    let mut cut = Vec::new();
    for (name, found) in [
        ("spf", records(spf, b"v=spf1")?),
        ("dmarc", records(dmarc, b"v=DMARC1")?),
    ] {
        if !found.iter().all(|record| kept_whole(record)) {
            cut.push(name);
        }
        let shown: Vec<String> = found
            .iter()
            .map(|record| clip(record, MAX_FACT_BYTES))
            .collect();
        kept.insert(name.to_owned(), json!(shown));
    }
    Some(with_cut(kept, &cut))
}

/// The landing page's status and its security headers, nothing else. A policy
/// sent in several `content-security-policy` headers is kept as one, its parts
/// joined by commas as HTTP joins them: each applies. Of any other header the
/// first is kept.
#[must_use]
pub fn security_headers(fetched: &Fetched) -> Value {
    let mut kept = Map::new();
    let mut cut = Vec::new();
    for name in SECURITY_HEADERS {
        let mut sent = fetched
            .headers
            .iter()
            .filter(|(seen, _)| seen.eq_ignore_ascii_case(name))
            .map(|(_, value)| value.as_str());
        let Some(first) = sent.next() else {
            continue;
        };
        let value = if name == "content-security-policy" {
            std::iter::once(first)
                .chain(sent)
                .collect::<Vec<_>>()
                .join(", ")
        } else {
            first.to_owned()
        };
        if !kept_whole(&value) {
            cut.push(name);
        }
        kept.insert(name.to_owned(), Value::from(clip(&value, MAX_FACT_BYTES)));
    }
    let result = Map::from_iter([
        ("status".to_owned(), json!(fetched.status)),
        ("headers".to_owned(), Value::Object(kept)),
    ]);
    with_cut(result, &cut)
}

/// The certificate's subject, issuer, validity and first names, nothing else.
/// A name that covers `target` is kept before any other, so whether the
/// certificate names the site is still known where its list is cut.
#[must_use]
pub fn certificate_facts(facts: &Value, target: &str) -> Option<Value> {
    let facts = facts.as_object()?;
    let mut kept: Map<String, Value> = CERTIFICATE_FACTS
        .iter()
        .filter_map(|field| {
            let text = facts.get(*field)?.as_str()?;
            Some(((*field).to_owned(), Value::from(clip(text, MAX_FACT_BYTES))))
        })
        .collect();
    let mut cut = Vec::new();
    if let Some(names) = facts.get("names").and_then(Value::as_array) {
        let (covering, others): (Vec<&str>, Vec<&str>) = names
            .iter()
            .filter_map(Value::as_str)
            .partition(|name| covers(name, target));
        if covering.len().saturating_add(others.len()) > MAX_NAMES {
            cut.push("names");
        }
        let names: Vec<Value> = covering
            .into_iter()
            .chain(others)
            .take(MAX_NAMES)
            .map(|name| Value::from(clip(name, site::MAX_TARGET_BYTES)))
            .collect();
        kept.insert("names".to_owned(), Value::Array(names));
    }
    Some(with_cut(kept, &cut))
}

/// Production's probe: nothing is ever read.
#[derive(Debug, Clone, Copy, Default)]
pub struct Disabled;

impl SiteProbe for Disabled {
    fn reads(&self) -> bool {
        false
    }

    fn txt<'a>(&'a self, _host: &'a str, _name: &'a str) -> Probe<'a, Answer> {
        Box::pin(std::future::ready(Answer::Unavailable))
    }

    fn get<'a>(&'a self, _host: &'a str, _path: &'a str) -> Probe<'a, Option<Fetched>> {
        Box::pin(std::future::ready(None))
    }

    fn certificate<'a>(&'a self, _host: &'a str) -> Probe<'a, Option<Value>> {
        Box::pin(std::future::ready(None))
    }
}

/// This machine's time, which an approval's dates are judged by.
#[must_use]
pub fn now() -> Instant {
    let micros = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|since| i64::try_from(since.as_micros()).ok());
    // A clock that cannot be read is before every approval.
    Instant::from_micros(micros.unwrap_or(0))
}

/// The most bytes the prober's answer may hold: its bounds are in
/// `nv-site-probe`, and a record's bytes are written as numbers.
const MAX_REPLY_BYTES: usize = 128 * 1024;

/// Public sites, read by the site prober: a process of its own that holds no
/// database, provider or session, asked on loopback (ADR-121). It is asked
/// only what the operator's approval allows now, and asks that again itself;
/// what it answers is held to the bounds of every other probe.
pub struct Public {
    client: Client<HttpConnector, Full<Bytes>>,
    port: u16,
    /// What an ask and its answer are sealed with; it is never sent.
    secret: String,
    approval: Approval,
}

impl std::fmt::Debug for Public {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Public")
            .field("port", &self.port)
            .field("approval", &self.approval)
            .finish_non_exhaustive()
    }
}

impl Public {
    #[must_use]
    pub fn new(port: u16, secret: &str, approval: Approval) -> Self {
        let mut connector = HttpConnector::new();
        connector.set_connect_timeout(Some(DEADLINE));
        Self {
            client: Client::builder(TokioExecutor::new()).build(connector),
            port,
            secret: secret.to_owned(),
            approval,
        }
    }

    /// The prober's answer about `host`. Why nothing was read is logged, without
    /// the site's name.
    async fn ask(&self, host: &str, read: Read) -> Reply {
        let purpose = read.purpose();
        let reply = if self.approval.allows(host, purpose, now()) {
            let ask = Ask {
                host: host.to_owned(),
                read,
            };
            self.sent(&ask)
                .await
                .unwrap_or(Reply::Unavailable(Failure::Connect))
        } else {
            Reply::Unavailable(Failure::NotApproved)
        };
        if let Reply::Unavailable(failure) = &reply {
            tracing::warn!(purpose = purpose.as_str(), ?failure, "a site was not read");
        }
        reply
    }

    /// The answer to `ask`, believed only when it is sealed for this very ask:
    /// another process may hold the port while the prober is down.
    async fn sent(&self, ask: &Ask) -> Option<Reply> {
        let body = serde_json::to_vec(ask).ok()?;
        let nonce = codec::random_value(32)?;
        let sealed = seal(&self.secret, Sealed::Ask, &nonce, &body)?;
        let request = Request::post(format!("http://127.0.0.1:{}{READ_PATH}", self.port))
            .header(SEAL_HEADER, format!("{nonce}.{sealed}"))
            .body(Full::new(Bytes::from(body)))
            .ok()?;
        let response = self.client.request(request).await.ok()?;
        if response.status() != 200 {
            return None;
        }
        let claimed = response
            .headers()
            .get(SEAL_HEADER)?
            .to_str()
            .ok()?
            .to_owned();
        let body = Limited::new(response.into_body(), MAX_REPLY_BYTES)
            .collect()
            .await
            .ok()?
            .to_bytes();
        is_sealed(&self.secret, Sealed::Answer, &nonce, &body, &claimed)
            .then(|| serde_json::from_slice(&body).ok())
            .flatten()
    }
}

impl SiteProbe for Public {
    fn approval(&self) -> Option<&Approval> {
        Some(&self.approval)
    }

    fn txt<'a>(&'a self, host: &'a str, name: &'a str) -> Probe<'a, Answer> {
        Box::pin(async move {
            let read = if name == host {
                Read::Spf
            } else if name == format!("_dmarc.{host}") {
                Read::Dmarc
            } else if name == site::location(Method::DnsTxt, host, "") {
                Read::DnsChallenge
            } else {
                return Answer::Unavailable;
            };
            match self.ask(host, read).await {
                Reply::Records(values) => Answer::Found(values),
                Reply::Absent => Answer::Absent,
                _ => Answer::Unavailable,
            }
        })
    }

    fn get<'a>(&'a self, host: &'a str, path: &'a str) -> Probe<'a, Option<Fetched>> {
        Box::pin(async move {
            let read = if path == "/" {
                Read::Page
            } else {
                Read::FileChallenge(path.strip_prefix(site::WELL_KNOWN_PATH)?.to_owned())
            };
            match self.ask(host, read).await {
                Reply::Page {
                    status,
                    headers,
                    body,
                } => Some(Fetched {
                    status,
                    headers,
                    body,
                }),
                _ => None,
            }
        })
    }

    fn certificate<'a>(&'a self, host: &'a str) -> Probe<'a, Option<Value>> {
        Box::pin(async move {
            match self.ask(host, Read::Certificate).await {
                Reply::Certificate(facts) => serde_json::to_value(facts).ok(),
                _ => None,
            }
        })
    }
}

/// What one site answers in a fixture.
#[derive(Debug, Clone, Default, serde::Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields, default)]
pub struct Scenario {
    /// TXT strings by the exact DNS name they are published at.
    pub txt: BTreeMap<String, Vec<String>>,
    /// File bodies by the exact path they are served at.
    pub well_known: BTreeMap<String, String>,
    /// The headers the landing page (`/`) answers with.
    pub headers: BTreeMap<String, String>,
    /// The facts of the certificate the site presents.
    pub certificate: Option<Value>,
    /// Nothing answers, as a site that cannot be reached.
    pub unavailable: bool,
}

/// Scenarios keyed by a site's canonical name; a name with none publishes no
/// record and serves nothing. Clones share their scenarios.
#[derive(Debug, Clone, Default)]
pub struct Fixture {
    scenarios: Arc<RwLock<BTreeMap<String, Scenario>>>,
    /// Read at each probe instead, when given.
    file: Option<Arc<PathBuf>>,
}

impl Fixture {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Scenarios read from `path` at each probe: a JSON object of scenarios
    /// by canonical name, at most [`MAX_FIXTURE_BYTES`].
    #[must_use]
    pub fn from_file(path: &str) -> Self {
        Self {
            file: Some(Arc::new(PathBuf::from(path))),
            ..Self::default()
        }
    }

    /// Sets what `host` answers, in place of what it answered.
    pub fn set(&self, host: &str, scenario: Scenario) {
        if let Ok(mut scenarios) = self.scenarios.write() {
            scenarios.insert(host.to_owned(), scenario);
        }
    }

    /// The scenario of `host` that answers: `Err` when nothing can (the
    /// file is unreadable, or the scenario says so), `Ok(None)` when none is set.
    fn answering(&self, host: &str) -> Result<Option<Scenario>, ()> {
        let found = if let Some(path) = &self.file {
            // A lab's local file of a few KiB, read whole; never production's.
            let mut text = Vec::new();
            std::fs::File::open(path.as_path())
                .and_then(|file| {
                    file.take(MAX_FIXTURE_BYTES.saturating_add(1))
                        .read_to_end(&mut text)
                })
                .map_err(|_| ())?;
            if u64::try_from(text.len()).map_or(true, |read| read > MAX_FIXTURE_BYTES) {
                return Err(());
            }
            serde_json::from_slice::<BTreeMap<String, Scenario>>(&text)
                .map_err(|_| ())?
                .remove(host)
        } else {
            self.scenarios.read().map_err(|_| ())?.get(host).cloned()
        };
        match found {
            Some(scenario) if scenario.unavailable => Err(()),
            found => Ok(found),
        }
    }
}

impl SiteProbe for Fixture {
    fn txt<'a>(&'a self, host: &'a str, name: &'a str) -> Probe<'a, Answer> {
        let answer = match self.answering(host) {
            Err(()) => Answer::Unavailable,
            Ok(scenario) => scenario
                .and_then(|scenario| scenario.txt.get(name).cloned())
                .map_or(Answer::Absent, |values| {
                    Answer::Found(values.into_iter().map(String::into_bytes).collect())
                }),
        };
        Box::pin(std::future::ready(answer))
    }

    fn get<'a>(&'a self, host: &'a str, path: &'a str) -> Probe<'a, Option<Fetched>> {
        let fetched = self.answering(host).ok().flatten().map(|scenario| {
            let page = |status, headers, body: &str| Fetched {
                status,
                headers,
                body: (body.len() <= MAX_READ_BYTES).then(|| body.as_bytes().to_vec()),
            };
            if path == "/" {
                let headers = scenario
                    .headers
                    .into_iter()
                    .map(|(name, value)| (name.to_ascii_lowercase(), value))
                    .collect();
                page(200, headers, "")
            } else {
                scenario.well_known.get(path).map_or_else(
                    || page(404, Vec::new(), ""),
                    |body| page(200, Vec::new(), body),
                )
            }
        });
        Box::pin(std::future::ready(fetched))
    }

    fn certificate<'a>(&'a self, host: &'a str) -> Probe<'a, Option<Value>> {
        let facts = self
            .answering(host)
            .ok()
            .flatten()
            .and_then(|scenario| scenario.certificate);
        Box::pin(std::future::ready(facts))
    }
}

/// A local lab's fixture server: every read is a plain HTTP `GET` to
/// `127.0.0.1` at its port, the site's name in `Host`. A TXT name is asked at
/// `/.nv-lab/txt/{name}` (a JSON array of strings, or 404), the certificate
/// at `/.nv-lab/certificate` (a JSON object), and a site's path at itself.
#[derive(Clone)]
pub struct Loopback {
    client: Client<HttpConnector, Full<Bytes>>,
    port: u16,
}

impl std::fmt::Debug for Loopback {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Loopback")
            .field("port", &self.port)
            .finish_non_exhaustive()
    }
}

impl Loopback {
    #[must_use]
    pub fn new(port: u16) -> Self {
        let mut connector = HttpConnector::new();
        connector.set_connect_timeout(Some(DEADLINE));
        Self {
            client: Client::builder(TokioExecutor::new()).build(connector),
            port,
        }
    }

    /// One `GET` of `path` for `host`, its body read up to the bound.
    async fn read(&self, host: &str, path: &str) -> Option<Fetched> {
        if !path.starts_with('/') {
            return None;
        }
        let request = Request::get(format!("http://127.0.0.1:{}{path}", self.port))
            .header(HOST, host)
            .header(USER_AGENT, AGENT)
            .body(Full::new(Bytes::new()))
            .ok()?;
        let response = self.client.request(request).await.ok()?;
        let (parts, body) = response.into_parts();
        // A value that is not text is still a header the site sent.
        let headers = parts
            .headers
            .iter()
            .map(|(name, value)| {
                (
                    name.as_str().to_owned(),
                    String::from_utf8_lossy(value.as_bytes()).into_owned(),
                )
            })
            .collect();
        let body = Limited::new(body, MAX_READ_BYTES)
            .collect()
            .await
            .ok()
            .map(|collected| collected.to_bytes().to_vec());
        Some(Fetched {
            status: parts.status.as_u16(),
            headers,
            body,
        })
    }
}

impl SiteProbe for Loopback {
    fn txt<'a>(&'a self, host: &'a str, name: &'a str) -> Probe<'a, Answer> {
        Box::pin(async move {
            match self.read(host, &format!("{LAB_TXT_PATH}{name}")).await {
                Some(Fetched {
                    status: 200,
                    body: Some(body),
                    ..
                }) => serde_json::from_slice::<Vec<String>>(&body)
                    .map_or(Answer::Unavailable, |values| {
                        Answer::Found(values.into_iter().map(String::into_bytes).collect())
                    }),
                Some(Fetched { status: 404, .. }) => Answer::Absent,
                _ => Answer::Unavailable,
            }
        })
    }

    fn get<'a>(&'a self, host: &'a str, path: &'a str) -> Probe<'a, Option<Fetched>> {
        Box::pin(self.read(host, path))
    }

    fn certificate<'a>(&'a self, host: &'a str) -> Probe<'a, Option<Value>> {
        Box::pin(async move {
            match self.read(host, LAB_CERTIFICATE_PATH).await {
                Some(Fetched {
                    status: 200,
                    body: Some(body),
                    ..
                }) => serde_json::from_slice::<Value>(&body)
                    .ok()
                    .filter(Value::is_object),
                _ => None,
            }
        })
    }
}
