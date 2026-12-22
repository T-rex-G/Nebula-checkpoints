//! The site verification capability (NX-6 continuation, mission §6) without a
//! database: what each probe reads and answers, the deadline and the bounds
//! every read is held to, the allow-listed facts an observation keeps, the
//! deployment settings production refuses, and the code of every site refusal.
//!
//! Nothing here leaves the machine: the loopback lab is a fixture server on
//! `127.0.0.1` this test starts, and every name is a testing one.

// Each test is one scenario, read top to bottom.
#![allow(clippy::too_many_lines)]

use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker};
use std::time::Duration;

use axum::Router;
use axum::body::Bytes;
use axum::extract::{Request, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use nv_authority::clock::rfc3339_text;
use nv_authority::public_read::{READ_PATH, SEAL_HEADER, Sealed, is_sealed, seal};
use nv_authority::session::Instant;
use nv_authority::site::{
    self, Answer, Class, Denial, Evidence, Method, Policy, Refusal, TargetRefusal,
};
use nv_authority_pg::site_findings::findings;
use nv_authority_pg::sites::{MAX_RESULT_BYTES, ObservationView, Observed};
use nv_control_plane::probe::{
    DEADLINE, Disabled, Fetched, Fixture, Loopback, MAX_FIXTURE_BYTES, MAX_READ_BYTES,
    MAX_TXT_RECORDS, Probe, SECURITY_HEADERS, Scenario, SiteProbe, bounded, certificate_facts,
    challenge, email_policy, file_answer, now, observe, security_headers,
};
use nv_control_plane::sites::{
    PublicSettings, READS_AT_ONCE, Sites, configured, public, refusal_of,
};
use serde_json::{Value, json};

type Outcome = Result<(), Box<dyn Error + Send + Sync>>;

/// A challenge id; the routes use the store's lowercase uuid.
const ID: &str = "0f5c2a40-1a0b-4c2e-8f3d-0c5b6a7e8f01";
const CLASSES: [Class; 3] = [
    Class::TlsCertificate,
    Class::DnsEmailPolicy,
    Class::SecurityHeaders,
];

/// The value of a read that is ready at its first poll: a ready read started no I/O.
fn ready<T>(mut read: Probe<'_, T>) -> Option<T> {
    match read.as_mut().poll(&mut Context::from_waker(Waker::noop())) {
        Poll::Ready(value) => Some(value),
        Poll::Pending => None,
    }
}

fn texts(values: &[&str]) -> Vec<String> {
    values.iter().map(|value| (*value).to_owned()).collect()
}

fn pairs(entries: &[(&str, &str)]) -> BTreeMap<String, String> {
    entries
        .iter()
        .map(|(name, value)| ((*name).to_owned(), (*value).to_owned()))
        .collect()
}

fn found(values: &[&str]) -> Answer {
    Answer::Found(
        values
            .iter()
            .map(|value| value.as_bytes().to_vec())
            .collect(),
    )
}

/// A probe that notes each read it is asked for, and answers nothing, or never.
#[derive(Debug, Default)]
struct Recording {
    calls: Mutex<Vec<String>>,
    hang: bool,
}

impl Recording {
    fn note(&self, call: String) {
        if let Ok(mut calls) = self.calls.lock() {
            calls.push(call);
        }
    }

    fn calls(&self) -> Vec<String> {
        self.calls
            .lock()
            .map_or_else(|_| Vec::new(), |calls| calls.to_vec())
    }

    fn answer<'a, T: Send + 'a>(&self, value: T) -> Probe<'a, T> {
        if self.hang {
            Box::pin(std::future::pending())
        } else {
            Box::pin(std::future::ready(value))
        }
    }
}

impl SiteProbe for Recording {
    fn txt<'a>(&'a self, host: &'a str, name: &'a str) -> Probe<'a, Answer> {
        self.note(format!("txt {host} {name}"));
        self.answer(Answer::Absent)
    }

    fn get<'a>(&'a self, host: &'a str, path: &'a str) -> Probe<'a, Option<Fetched>> {
        self.note(format!("get {host} {path}"));
        self.answer(None)
    }

    fn certificate<'a>(&'a self, host: &'a str) -> Probe<'a, Option<Value>> {
        self.note(format!("cert {host}"));
        self.answer(None)
    }
}

#[tokio::test]
async fn disabled_answers_unavailable_without_a_network() {
    let probe = Disabled;
    assert_eq!(
        ready(probe.txt("shop.example", "_nebulavisory-challenge.shop.example")),
        Some(Answer::Unavailable)
    );
    assert_eq!(ready(probe.get("shop.example", "/")), Some(None));
    assert_eq!(ready(probe.certificate("shop.example")), Some(None));
    assert_eq!(
        challenge(&probe, Method::DnsTxt, "shop.example", ID).await,
        Evidence {
            method: Method::DnsTxt,
            location: "_nebulavisory-challenge.shop.example".to_owned(),
            answer: Answer::Unavailable,
        }
    );
    assert_eq!(
        challenge(&probe, Method::HttpsWellKnown, "www.shop.example", ID)
            .await
            .answer,
        Answer::Unavailable
    );
    for class in CLASSES {
        assert_eq!(
            observe(&probe, class, "shop.example").await,
            Observed::Unavailable,
            "{class:?}"
        );
    }
}

fn kind(sites: &Sites) -> String {
    format!("{:?}", sites.probe)
}

/// A lab's settings, outside production.
fn lab(
    mode: Option<&str>,
    port: Option<&str>,
    fixtures: Option<&str>,
) -> Result<(Policy, String), String> {
    configured(mode, port, fixtures, false).map(|sites| (sites.policy, kind(&sites)))
}

#[test]
fn configured_refuses_a_lab_probe_in_production() {
    for (mode, port, fixtures) in [
        (Some("fixture"), None, None),
        (Some("loopback"), Some("8080"), None),
        (None, Some("8080"), None),
        (None, None, Some("/tmp/x")),
        (Some("disabled"), Some("1"), None),
        (Some("disabled"), None, Some("/tmp/x")),
        (Some("bogus"), None, None),
        (Some(""), None, None),
    ] {
        assert!(
            configured(mode, port, fixtures, true).is_err(),
            "production refuses {mode:?} {port:?} {fixtures:?}"
        );
    }
    for mode in [None, Some("disabled")] {
        let sites = configured(mode, None, None, true);
        assert!(
            sites.as_ref().is_ok_and(
                |sites| sites.policy == Policy::Customer && kind(sites).contains("Disabled")
            ),
            "production reads nothing and takes public names only ({mode:?})"
        );
    }

    let disabled = lab(None, None, None);
    assert!(
        disabled
            .as_ref()
            .is_ok_and(|(policy, probe)| *policy == Policy::Customer && probe.contains("Disabled"))
    );
    let fixture = lab(Some("fixture"), None, None);
    assert!(
        fixture
            .as_ref()
            .is_ok_and(|(policy, probe)| *policy == Policy::LocalLab && probe.contains("Fixture"))
    );
    assert!(
        lab(Some("fixture"), None, Some("/tmp/f.json"))
            .is_ok_and(|(policy, _)| policy == Policy::LocalLab)
    );
    for port in ["8080", "1", "65535"] {
        let loopback = lab(Some("loopback"), Some(port), None);
        assert!(
            loopback
                .as_ref()
                .is_ok_and(|(policy, probe)| *policy == Policy::LocalLab
                    && probe.contains("Loopback")
                    && probe.contains(port)),
            "{port}: {loopback:?}"
        );
    }
    for port in [
        None,
        Some("0"),
        Some("+80"),
        Some("-1"),
        Some("65536"),
        Some("80x"),
        Some(""),
        Some(" 80"),
    ] {
        assert!(
            lab(Some("loopback"), port, None).is_err(),
            "loopback refuses the port {port:?}"
        );
    }
    for (mode, port, fixtures) in [
        (Some("loopback"), Some("8080"), Some("f")),
        (Some("fixture"), Some("1"), None),
        (Some("disabled"), Some("1"), None),
        (Some("disabled"), None, Some("f")),
        (Some(""), None, None),
        (Some("FIXTURE"), None, None),
        (Some("dns"), None, None),
    ] {
        assert!(
            lab(mode, port, fixtures).is_err(),
            "{mode:?} {port:?} {fixtures:?}"
        );
    }
}

const SECRET: &str = "a-secret-of-the-lab-of-32-letters";
const ORIGIN: &str = "https://genesis.nebulavisory.com";

/// An approval of two names from an hour before now to an hour after, its
/// purposes as given, moved by `hours`.
fn approved(purposes: &[&str], hours: i64) -> String {
    let at = |hour: i64| {
        let micros = hours.saturating_add(hour).saturating_mul(3_600_000_000);
        let at = now().micros().saturating_add(micros);
        rfc3339_text(Instant::from_micros(at))
    };
    json!({
        "version": 1, "origin": ORIGIN,
        "targets": ["shop.com", "www.shop.com"], "purposes": purposes,
        "notBefore": at(-1), "notAfter": at(1), "dailyReads": 10,
        "approvedBy": "The lab", "reference": "this test"
    })
    .to_string()
}

/// Public sites are read only where every part is there: the prober's port,
/// the secret, an approval, and the origin it is for. In no mode, in
/// production or out of it, does one setting alone turn it on.
#[test]
fn public_reading_needs_every_part_of_it() {
    let approval = approved(&["control_proof"], 0);
    let whole = PublicSettings {
        port: Some("7820"),
        secret: Some(SECRET),
        approval: Some(&approval),
        origin: Some(ORIGIN),
    };
    let sites = public(whole);
    assert!(
        sites
            .as_ref()
            .is_ok_and(|sites| sites.policy == Policy::Customer && kind(sites).contains("Public")),
        "{sites:?}"
    );
    assert!(
        sites.is_ok_and(|sites| !kind(&sites).contains(SECRET)),
        "the secret is not said"
    );
    let without = |change: fn(&mut PublicSettings<'_>)| {
        let mut settings = whole;
        change(&mut settings);
        public(settings).is_err()
    };
    for refused in [
        without(|s| s.port = None),
        without(|s| s.port = Some("0")),
        without(|s| s.port = Some("65536")),
        without(|s| s.port = Some("+80")),
        without(|s| s.secret = None),
        without(|s| s.secret = Some("short")),
        without(|s| s.approval = None),
        without(|s| s.approval = Some("")),
        without(|s| s.approval = Some("{}")),
        without(|s| s.origin = None),
        without(|s| s.origin = Some("https://app.nebulavisory.com")),
        without(|s| *s = PublicSettings::default()),
    ] {
        assert!(refused);
    }
    for production in [true, false] {
        for mode in ["public", "Public", "dns"] {
            assert!(configured(Some(mode), None, None, production).is_err());
        }
    }
}

/// Each ask, and whether the plane sealed it.
type Asked = Arc<Mutex<Vec<(bool, Value)>>>;

/// How an answer to the ask made with a nonce is sealed.
type Sealing = fn(&str, &[u8]) -> Option<String>;

/// A stand-in for the prober: keeps what it is asked and answers `reply`.
async fn prober(reply: (u16, Vec<u8>)) -> Result<(u16, Asked), Box<dyn Error + Send + Sync>> {
    listening(reply, |nonce, body| {
        seal(SECRET, Sealed::Answer, nonce, body)
    })
    .await
}

/// Whoever holds the prober's port, sealing as `sealing` does.
async fn listening(
    reply: (u16, Vec<u8>),
    sealing: Sealing,
) -> Result<(u16, Asked), Box<dyn Error + Send + Sync>> {
    let asked = Asked::default();
    let kept = Arc::clone(&asked);
    let answer = move |headers: HeaderMap, body: Bytes| {
        let sent = headers.get(SEAL_HEADER).and_then(|sent| sent.to_str().ok());
        let (nonce, claimed) = sent
            .and_then(|sent| sent.split_once('.'))
            .unwrap_or_default();
        if let Ok(mut kept) = kept.lock() {
            kept.push((
                is_sealed(SECRET, Sealed::Ask, nonce, &body, claimed),
                serde_json::from_slice(&body).unwrap_or_default(),
            ));
        }
        let status = StatusCode::from_u16(reply.0).unwrap_or_default();
        let mut sealed = HeaderMap::new();
        let seal = sealing(nonce, &reply.1).and_then(|seal| seal.parse().ok());
        if let Some(seal) = seal {
            sealed.insert(SEAL_HEADER, seal);
        }
        std::future::ready((status, sealed, reply.1.clone()))
    };
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let port = listener.local_addr()?.port();
    let routes = Router::new().route(READ_PATH, axum::routing::post(answer));
    tokio::spawn(async move { axum::serve(listener, routes).await });
    Ok((port, asked))
}

fn reading(port: u16, approval: &str) -> Result<Sites, String> {
    public(PublicSettings {
        port: Some(&port.to_string()),
        secret: Some(SECRET),
        approval: Some(approval),
        origin: Some(ORIGIN),
    })
}

#[tokio::test]
async fn the_prober_is_asked_what_was_approved_and_nothing_else() -> Outcome {
    let absent = (200, br#""absent""#.to_vec());
    let (port, asked) = prober(absent).await?;
    let all = [
        "control_proof",
        "tls_certificate",
        "dns_email_policy",
        "security_headers",
    ];
    let sites = reading(port, &approved(&all, 0))?;
    let probe = sites.probe.as_ref();
    let heard = || {
        asked
            .lock()
            .map_or_else(|_| Vec::new(), |mut heard| std::mem::take(&mut *heard))
    };
    let ask = |read: Value| (true, json!({ "host": "www.shop.com", "read": read }));
    challenge(probe, Method::DnsTxt, "www.shop.com", ID).await;
    assert_eq!(heard(), [ask(json!("dns_challenge"))]);
    challenge(probe, Method::HttpsWellKnown, "www.shop.com", ID).await;
    assert_eq!(heard(), [ask(json!({ "file_challenge": ID }))]);
    observe(probe, Class::TlsCertificate, "www.shop.com").await;
    assert_eq!(heard(), [ask(json!("certificate"))]);
    observe(probe, Class::SecurityHeaders, "www.shop.com").await;
    assert_eq!(heard(), [ask(json!("page"))]);
    observe(probe, Class::DnsEmailPolicy, "www.shop.com").await;
    let mut both = heard();
    both.sort_by_key(|(_, ask)| ask.to_string());
    assert_eq!(both, [ask(json!("dmarc")), ask(json!("spf"))]);

    // Another name, another place on an approved one, and a site under it.
    let elsewhere = [
        probe.txt("www.shop.com", "secret.www.shop.com").await == Answer::Unavailable,
        probe.get("www.shop.com", "/admin").await.is_none(),
        probe.get("api.shop.com", "/").await.is_none(),
        probe.certificate("127.0.0.1").await.is_none(),
    ];
    assert_eq!(elsewhere, [true; 4]);
    // What was not approved, or not yet, or no longer.
    for approval in [
        approved(&["control_proof"], 0),
        approved(&["tls_certificate"], 2),
        approved(&["tls_certificate"], -2),
    ] {
        let sites = reading(port, &approval)?;
        let observed = observe(sites.probe.as_ref(), Class::TlsCertificate, "shop.com").await;
        assert_eq!(observed, Observed::Unavailable, "{approval}");
    }
    assert_eq!(heard(), [], "the prober was not asked");
    Ok(())
}

/// The port is loopback's, and another process may hold it while the prober is
/// down: what it answers is believed only when it is sealed for the very ask,
/// and it is never sent the secret that would let it.
#[tokio::test]
async fn an_answer_nobody_sealed_for_the_ask_is_nothing_read() -> Outcome {
    let found = (200, br#"{"records":[[118,61]]}"#.to_vec());
    let (port, _) = prober(found.clone()).await?;
    let sites = reading(port, &approved(&["control_proof"], 0))?;
    let name = "_nebulavisory-challenge.www.shop.com";
    let read = sites.probe.txt("www.shop.com", name).await;
    assert_eq!(read, Answer::Found(vec![b"v=".to_vec()]));
    let impostors: [Sealing; 5] = [
        |_, _| None,
        |_, _| Some(String::new()),
        |nonce, body| {
            seal(
                "another-secret-of-32-characters!",
                Sealed::Answer,
                nonce,
                body,
            )
        },
        |_, body| seal(SECRET, Sealed::Answer, "an-earlier-nonce", body),
        |nonce, body| seal(SECRET, Sealed::Ask, nonce, body),
    ];
    for (at, impostor) in impostors.into_iter().enumerate() {
        let (port, _) = listening(found.clone(), impostor).await?;
        let sites = reading(port, &approved(&["control_proof"], 0))?;
        let read = sites.probe.txt("www.shop.com", name).await;
        assert_eq!(read, Answer::Unavailable, "impostor {at}");
    }
    Ok(())
}

/// What the prober says is held to the bounds of any probe, and what it does
/// not say well is nothing read.
#[tokio::test]
async fn the_probers_answer_is_judged_like_any_other() -> Outcome {
    let approval = approved(&["control_proof", "tls_certificate"], 0);
    let records = |values: Vec<Vec<u8>>| json!({ "records": values }).to_string().into_bytes();
    let many = vec![b"x".to_vec(); MAX_TXT_RECORDS.saturating_add(1)];
    for (reply, expected) in [
        ((200, records(vec![b"nv1=a".to_vec()])), found(&["nv1=a"])),
        ((200, br#""absent""#.to_vec()), Answer::Absent),
        (
            (200, br#"{"unavailable":"refused_address"}"#.to_vec()),
            Answer::Unavailable,
        ),
        ((200, records(many)), Answer::Unavailable),
        ((200, vec![b' '; 200 * 1024]), Answer::Unavailable),
        (
            (
                200,
                br#"{"page":{"status":200,"headers":[],"body":null}}"#.to_vec(),
            ),
            Answer::Unavailable,
        ),
        ((200, b"nv1=a".to_vec()), Answer::Unavailable),
        (
            (200, br#"{"records":[[1]],"more":1}"#.to_vec()),
            Answer::Unavailable,
        ),
        ((401, br#""absent""#.to_vec()), Answer::Unavailable),
    ] {
        let (port, _) = prober(reply.clone()).await?;
        let sites = reading(port, &approval)?;
        let read = challenge(sites.probe.as_ref(), Method::DnsTxt, "shop.com", ID).await;
        assert_eq!(
            read.answer,
            expected,
            "{:?}",
            String::from_utf8_lossy(&reply.1).get(..40)
        );
    }
    let shown = json!({ "certificate": {
        "issuer": "CN=Lab", "notAfter": "2036-01-01T00:00:00Z", "names": ["shop.com"]
    } });
    let (port, _) = prober((200, shown.to_string().into_bytes())).await?;
    let sites = reading(port, &approval)?;
    assert_eq!(
        observe(sites.probe.as_ref(), Class::TlsCertificate, "shop.com").await,
        Observed::Recorded(json!({
            "issuer": "CN=Lab", "notAfter": "2036-01-01T00:00:00Z", "names": ["shop.com"]
        }))
    );
    // No prober there at all.
    let nobody = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await?
        .local_addr()?;
    let sites = reading(nobody.port(), &approval)?;
    let read = challenge(sites.probe.as_ref(), Method::DnsTxt, "shop.com", ID).await;
    assert_eq!(read.answer, Answer::Unavailable);
    Ok(())
}

#[tokio::test]
async fn fixture_answers_only_what_its_scenario_publishes() {
    let file = format!("{}{ID}", site::WELL_KNOWN_PATH);
    let fixture = Fixture::new();
    fixture.set(
        "shop.test",
        Scenario {
            txt: BTreeMap::from([(
                "_nebulavisory-challenge.shop.test".to_owned(),
                texts(&["nv1=a.b"]),
            )]),
            well_known: pairs(&[(&file, "tok")]),
            headers: pairs(&[("Strict-Transport-Security", "max-age=1")]),
            certificate: Some(json!({ "subject": "CN=shop.test" })),
            ..Scenario::default()
        },
    );
    assert_eq!(
        fixture
            .txt("shop.test", "_nebulavisory-challenge.shop.test")
            .await,
        found(&["nv1=a.b"])
    );
    assert_eq!(
        fixture.txt("shop.test", "other.shop.test").await,
        Answer::Absent
    );
    // A site with no scenario publishes nothing and serves nothing.
    assert_eq!(
        fixture
            .txt("other.test", "_nebulavisory-challenge.other.test")
            .await,
        Answer::Absent
    );
    assert_eq!(fixture.get("other.test", "/").await, None);
    assert_eq!(fixture.certificate("other.test").await, None);

    assert_eq!(
        fixture.get("shop.test", "/").await,
        Some(Fetched {
            status: 200,
            headers: vec![(
                "strict-transport-security".to_owned(),
                "max-age=1".to_owned()
            )],
            body: Some(Vec::new()),
        })
    );
    assert_eq!(
        fixture.get("shop.test", &file).await,
        Some(Fetched {
            status: 200,
            headers: Vec::new(),
            body: Some(b"tok".to_vec())
        })
    );
    assert_eq!(
        fixture
            .get("shop.test", "/elsewhere")
            .await
            .map(|page| page.status),
        Some(404)
    );
    assert_eq!(
        fixture.certificate("shop.test").await,
        Some(json!({ "subject": "CN=shop.test" }))
    );
    assert_eq!(
        challenge(&fixture, Method::HttpsWellKnown, "shop.test", ID)
            .await
            .answer,
        found(&["tok"])
    );

    // Clones answer from the same scenarios: a site that cannot be reached answers nothing at all.
    let clone = fixture.clone();
    clone.set(
        "shop.test",
        Scenario {
            unavailable: true,
            ..Scenario::default()
        },
    );
    assert_eq!(
        fixture
            .txt("shop.test", "_nebulavisory-challenge.shop.test")
            .await,
        Answer::Unavailable
    );
    assert_eq!(fixture.get("shop.test", "/").await, None);
    assert_eq!(fixture.certificate("shop.test").await, None);

    // A file one byte over the read bound is not read, so it proves nothing; one at the bound is.
    for (size, readable) in [
        (MAX_READ_BYTES.saturating_add(1), false),
        (MAX_READ_BYTES, true),
    ] {
        let body = "x".repeat(size);
        fixture.set(
            "big.test",
            Scenario {
                well_known: pairs(&[(&file, &body)]),
                ..Scenario::default()
            },
        );
        assert_eq!(
            fixture
                .get("big.test", &file)
                .await
                .map(|page| page.body.is_some()),
            Some(readable)
        );
        let answer = challenge(&fixture, Method::HttpsWellKnown, "big.test", ID)
            .await
            .answer;
        assert_eq!(answer == Answer::Unavailable, !readable, "{size} bytes");
    }
}

#[tokio::test]
async fn challenge_reads_only_the_challenge_location() {
    let probe = Recording::default();
    let dns = challenge(&probe, Method::DnsTxt, "shop.example", ID).await;
    assert_eq!(
        probe.calls(),
        ["txt shop.example _nebulavisory-challenge.shop.example"]
    );
    assert_eq!(
        dns.location,
        site::location(Method::DnsTxt, "shop.example", ID)
    );
    assert_eq!(dns.answer, Answer::Absent);

    let probe = Recording::default();
    let file = challenge(&probe, Method::HttpsWellKnown, "www.shop.example", ID).await;
    assert_eq!(
        probe.calls(),
        [format!(
            "get www.shop.example {}{ID}",
            site::WELL_KNOWN_PATH
        )]
    );
    assert_eq!(
        file.location,
        site::location(Method::HttpsWellKnown, "www.shop.example", ID)
    );
    assert_eq!(
        file.answer,
        Answer::Unavailable,
        "nothing answered the file's address"
    );

    // An observation reads the site's own name, and its DMARC name under it; nothing else.
    for (class, calls) in [
        (
            Class::DnsEmailPolicy,
            texts(&[
                "txt shop.example shop.example",
                "txt shop.example _dmarc.shop.example",
            ]),
        ),
        (Class::SecurityHeaders, texts(&["get shop.example /"])),
        (Class::TlsCertificate, texts(&["cert shop.example"])),
    ] {
        let probe = Recording::default();
        let observed = observe(&probe, class, "shop.example").await;
        assert_eq!(probe.calls(), calls, "{class:?}");
        let expected = match class {
            Class::DnsEmailPolicy => Observed::Recorded(json!({ "spf": [], "dmarc": [] })),
            Class::SecurityHeaders | Class::TlsCertificate => Observed::Unavailable,
        };
        assert_eq!(observed, expected, "{class:?}");
    }
}

#[test]
fn a_redirect_or_an_error_proves_nothing() {
    let fetched = |status, body: Option<&[u8]>| {
        Some(Fetched {
            status,
            headers: Vec::new(),
            body: body.map(<[u8]>::to_vec),
        })
    };
    for status in [301, 302, 303, 307, 308, 500, 503, 401, 403] {
        assert_eq!(
            file_answer(fetched(status, Some(b"tok".as_slice()))),
            Answer::Unavailable,
            "{status}"
        );
    }
    assert_eq!(
        file_answer(fetched(200, None)),
        Answer::Unavailable,
        "a body over the bound"
    );
    for status in [404, 410] {
        assert_eq!(
            file_answer(fetched(status, None)),
            Answer::Absent,
            "{status}"
        );
    }
    assert_eq!(file_answer(None), Answer::Unavailable, "nothing answered");
    assert_eq!(
        file_answer(fetched(200, Some(b"tok".as_slice()))),
        found(&["tok"])
    );
    assert_eq!(
        file_answer(fetched(200, Some(b"".as_slice()))),
        Answer::Found(vec![Vec::new()])
    );
}

#[test]
fn answers_past_the_bounds_are_unavailable() {
    assert_eq!((MAX_TXT_RECORDS, MAX_READ_BYTES), (16, 4096));
    let records = |count: usize, size: usize| Answer::Found(vec![vec![b'a'; size]; count]);
    assert_eq!(
        bounded(records(17, 1)),
        Answer::Unavailable,
        "one record too many"
    );
    assert_eq!(
        bounded(records(16, 256)),
        records(16, 256),
        "at both bounds"
    );
    assert_eq!(
        bounded(Answer::Found(vec![vec![b'a'; 4096], vec![b'a'; 1]])),
        Answer::Unavailable,
        "one byte too many"
    );
    assert_eq!(
        bounded(Answer::Found(vec![vec![b'a'; 4096]])),
        records(1, 4096)
    );
    assert_eq!(bounded(Answer::Absent), Answer::Absent);
    assert_eq!(bounded(Answer::Unavailable), Answer::Unavailable);
    assert_eq!(
        bounded(Answer::Found(Vec::new())),
        Answer::Found(Vec::new())
    );
}

#[tokio::test(start_paused = true)]
async fn a_probe_that_never_answers_is_cut_at_the_deadline() {
    let probe = Recording {
        hang: true,
        ..Recording::default()
    };
    for method in [Method::DnsTxt, Method::HttpsWellKnown] {
        let at = tokio::time::Instant::now();
        assert_eq!(
            challenge(&probe, method, "shop.example", ID).await.answer,
            Answer::Unavailable
        );
        assert_eq!(at.elapsed(), DEADLINE, "{method:?}");
    }
    for class in CLASSES {
        let at = tokio::time::Instant::now();
        assert_eq!(
            observe(&probe, class, "shop.example").await,
            Observed::Unavailable,
            "{class:?}"
        );
        // An email policy's two reads run together: one deadline, not two.
        assert_eq!(at.elapsed(), DEADLINE, "{class:?}");
    }
}

fn sorted_keys(value: &Value) -> Vec<String> {
    let mut keys: Vec<String> = value
        .as_object()
        .map_or_else(Vec::new, |object| object.keys().cloned().collect());
    keys.sort();
    keys
}

#[tokio::test]
async fn observations_keep_only_allow_listed_bounded_facts() -> Outcome {
    let policy = "x".repeat(2000);
    let names: Vec<String> = (0..20).map(|n| format!("n{n}.shop.example")).collect();
    let fixture = Fixture::new();
    fixture.set(
        "shop.example",
        Scenario {
            headers: pairs(&[
                ("Strict-Transport-Security", "max-age=63072000"),
                ("Server", "nginx"),
                ("Set-Cookie", "a=b"),
                ("Content-Security-Policy", &policy),
                ("Location", "https://elsewhere.example/"),
            ]),
            certificate: Some(json!({
                "subject": "CN=a", "issuer": "CN=ca", "notBefore": "2026-01-01T00:00:00Z",
                "notAfter": "2027-01-01T00:00:00Z", "serialNumber": "01", "pem": "-----BEGIN CERTIFICATE-----",
                "names": names,
            })),
            txt: BTreeMap::from([
                ("shop.example".to_owned(), texts(&["v=spf1 -all", "google-site-verification=x"])),
                ("_dmarc.shop.example".to_owned(), texts(&["V=DMARC1; p=reject"])),
            ]),
            ..Scenario::default()
        },
    );

    let Observed::Recorded(headers) =
        observe(&fixture, Class::SecurityHeaders, "shop.example").await
    else {
        return Err("the security headers were not recorded".into());
    };
    assert_eq!(sorted_keys(&headers), ["cut", "headers", "status"]);
    assert_eq!(
        headers.get("cut"),
        Some(&json!(["content-security-policy"])),
        "what was kept only in part is named"
    );
    assert_eq!(headers.get("status"), Some(&json!(200)));
    let kept = headers.get("headers").ok_or("no headers")?;
    assert_eq!(
        sorted_keys(kept),
        ["content-security-policy", "strict-transport-security"]
    );
    assert_eq!(
        kept.get("content-security-policy")
            .and_then(Value::as_str)
            .map(str::len),
        Some(512)
    );

    let Observed::Recorded(certificate) =
        observe(&fixture, Class::TlsCertificate, "shop.example").await
    else {
        return Err("the certificate was not recorded".into());
    };
    assert_eq!(
        sorted_keys(&certificate),
        ["cut", "issuer", "names", "notAfter", "notBefore", "subject"]
    );
    assert_eq!(certificate.get("cut"), Some(&json!(["names"])));
    assert_eq!(
        certificate
            .get("names")
            .and_then(Value::as_array)
            .map(Vec::len),
        Some(16)
    );
    assert_eq!(certificate.get("subject"), Some(&json!("CN=a")));

    assert_eq!(
        observe(&fixture, Class::DnsEmailPolicy, "shop.example").await,
        Observed::Recorded(json!({ "spf": ["v=spf1 -all"], "dmarc": ["V=DMARC1; p=reject"] }))
    );

    // Certificate facts that are not an object are nothing read.
    fixture.set(
        "text.example",
        Scenario {
            certificate: Some(json!("text")),
            ..Scenario::default()
        },
    );
    assert_eq!(
        observe(&fixture, Class::TlsCertificate, "text.example").await,
        Observed::Unavailable
    );
    // A domain with no records has an empty policy, read.
    fixture.set("bare.example", Scenario::default());
    assert_eq!(
        observe(&fixture, Class::DnsEmailPolicy, "bare.example").await,
        Observed::Recorded(json!({ "spf": [], "dmarc": [] }))
    );

    // The worst case: every allow-listed header at 10 KiB still fits the store's bound.
    let long = "h".repeat(10_240);
    fixture.set(
        "worst.example",
        Scenario {
            headers: SECURITY_HEADERS
                .iter()
                .map(|name| ((*name).to_owned(), long.clone()))
                .collect(),
            ..Scenario::default()
        },
    );
    let Observed::Recorded(worst) =
        observe(&fixture, Class::SecurityHeaders, "worst.example").await
    else {
        return Err("the worst case was not recorded".into());
    };
    assert_eq!(
        sorted_keys(worst.get("headers").ok_or("no headers")?).len(),
        SECURITY_HEADERS.len()
    );
    assert!(worst.to_string().len() <= MAX_RESULT_BYTES);
    Ok(())
}

#[test]
fn email_policy_needs_both_names() {
    assert_eq!(
        email_policy(&found(&["v=spf1 -all"]), &Answer::Unavailable),
        None
    );
    assert_eq!(email_policy(&Answer::Unavailable, &Answer::Absent), None);
    assert_eq!(
        email_policy(&Answer::Unavailable, &Answer::Unavailable),
        None
    );
    assert_eq!(
        email_policy(&Answer::Absent, &Answer::Absent),
        Some(json!({ "spf": [], "dmarc": [] }))
    );
    // The tag is matched without regard to case; a record without it is not kept.
    assert_eq!(
        email_policy(
            &found(&["V=SPF1 ~all", "v=spf", "x"]),
            &found(&["v=dmarc1; p=none", "v=DMARC"])
        ),
        Some(json!({ "spf": ["V=SPF1 ~all"], "dmarc": ["v=dmarc1; p=none"] }))
    );
}

/// The findings the store derives from what the probe keeps of `scenario`.
async fn shown(
    target: &str,
    class: Class,
    scenario: Scenario,
) -> Result<Vec<&'static str>, Box<dyn Error + Send + Sync>> {
    let fixture = Fixture::new();
    fixture.set(target, scenario);
    let Observed::Recorded(result) = observe(&fixture, class, target).await else {
        return Err("the observation was not recorded".into());
    };
    let seen = ObservationView {
        observation_id: ID.to_owned(),
        policy_id: ID.to_owned(),
        epoch: 2,
        class: class.as_str().to_owned(),
        observed_at: "2026-12-21T00:00:00Z".to_owned(),
        result,
    };
    Ok(findings(target, &[seen], Instant::from_micros(0))
        .into_iter()
        .map(|finding| finding.rule)
        .collect())
}

/// A fact longer than what is kept never becomes a finding it does not hold:
/// the site's own name past the names kept, a directive past the bytes kept,
/// a policy sent in a second header.
#[tokio::test]
async fn what_is_cut_shows_no_false_finding() -> Outcome {
    let names: Vec<String> = (0..40)
        .map(|n| format!("n{n}.other.example"))
        .chain(["*.shop.example".to_owned()])
        .collect();
    let many = |names: Vec<String>| Scenario {
        certificate: Some(json!({ "notAfter": "2099-01-01T00:00:00Z", "names": names })),
        ..Scenario::default()
    };
    assert_eq!(
        shown(
            "www.shop.example",
            Class::TlsCertificate,
            many(names.clone())
        )
        .await?,
        [""; 0],
        "the 41st name covers the site"
    );
    assert_eq!(
        shown("www.else.example", Class::TlsCertificate, many(names)).await?,
        ["certificate_name_mismatch"],
        "none of the 41 does"
    );

    let sent = |policies: &[&str]| Scenario {
        headers: BTreeMap::from([
            (
                "Strict-Transport-Security".to_owned(),
                "max-age=31536000".to_owned(),
            ),
            ("X-Content-Type-Options".to_owned(), "nosniff".to_owned()),
            ("Content-Security-Policy".to_owned(), policies.join(", ")),
        ]),
        ..Scenario::default()
    };
    let long = format!(
        "img-src {}; frame-ancestors 'none'",
        "https://a.example ".repeat(60)
    );
    assert_eq!(
        shown("www.shop.example", Class::SecurityHeaders, sent(&[&long])).await?,
        [""; 0]
    );
    let two = Fetched {
        status: 200,
        headers: vec![
            (
                "content-security-policy".to_owned(),
                "default-src 'self'".to_owned(),
            ),
            (
                "Content-Security-Policy".to_owned(),
                "frame-ancestors 'none'".to_owned(),
            ),
        ],
        body: None,
    };
    assert_eq!(
        security_headers(&two)
            .get("headers")
            .and_then(|kept| kept.get("content-security-policy")),
        Some(&json!("default-src 'self', frame-ancestors 'none'")),
        "each policy sent applies"
    );
    let record = format!("v=spf1 {} +all", "ip4:192.0.2.1 ".repeat(60));
    assert_eq!(
        email_policy(&found(&[&record]), &Answer::Absent).and_then(|kept| kept.get("cut").cloned()),
        Some(json!(["spf"]))
    );
    // A NUL is one character `jsonb` cannot hold: the fact is kept without it, and named.
    assert_eq!(
        email_policy(&found(&["v=spf1 \0 -all"]), &Answer::Absent),
        Some(json!({ "spf": ["v=spf1 \u{fffd} -all"], "dmarc": [], "cut": ["spf"] }))
    );
    assert_eq!(
        certificate_facts(
            &json!({ "subject": "CN=a\0b", "names": ["www.shop.example\0.other.example"] }),
            "www.shop.example"
        ),
        Some(
            json!({ "subject": "CN=a\u{fffd}b", "names": ["www.shop.example\u{fffd}.other.example"] })
        )
    );
    Ok(())
}

#[tokio::test]
async fn a_fixture_file_is_read_at_each_probe() -> Outcome {
    let path = std::env::temp_dir().join(format!("nv-site-fixture-{}.json", std::process::id()));
    let fixture = Fixture::from_file(path.to_str().ok_or("the temporary path is not UTF-8")?);
    let one = r#"{"shop.test":{"txt":{"n.shop.test":["one"]}}}"#;

    std::fs::write(&path, one)?;
    assert_eq!(
        fixture.txt("shop.test", "n.shop.test").await,
        found(&["one"])
    );
    std::fs::write(&path, r#"{"shop.test":{"txt":{"n.shop.test":["two"]}}}"#)?;
    assert_eq!(
        fixture.txt("shop.test", "n.shop.test").await,
        found(&["two"]),
        "read again at each probe"
    );
    assert_eq!(
        fixture.txt("absent.test", "n.absent.test").await,
        Answer::Absent
    );

    // A file of exactly the bound is read; one byte more is not.
    let bound = usize::try_from(MAX_FIXTURE_BYTES)?;
    let mut padded = " ".repeat(bound.saturating_sub(one.len()));
    padded.push_str(one);
    std::fs::write(&path, &padded)?;
    assert_eq!(
        fixture.txt("shop.test", "n.shop.test").await,
        found(&["one"]),
        "at the bound"
    );
    padded.insert(0, ' ');
    std::fs::write(&path, &padded)?;
    assert_eq!(
        fixture.txt("shop.test", "n.shop.test").await,
        Answer::Unavailable,
        "one byte over"
    );

    for unreadable in [
        r#"{"shop.test":{"unknownField":1}}"#,
        "not json",
        r#"{"shop.test":{"unavailable":true}}"#,
    ] {
        std::fs::write(&path, unreadable)?;
        assert_eq!(
            fixture.txt("shop.test", "n.shop.test").await,
            Answer::Unavailable,
            "{unreadable}"
        );
        assert_eq!(fixture.get("shop.test", "/").await, None, "{unreadable}");
    }
    std::fs::remove_file(&path)?;
    assert_eq!(
        fixture.txt("shop.test", "n.shop.test").await,
        Answer::Unavailable,
        "no file"
    );
    Ok(())
}

/// A local lab's fixture server, noting each request it is asked.
#[derive(Debug, Clone)]
struct Lab {
    port: u16,
    seen: Arc<Mutex<Vec<(String, String, String)>>>,
}

impl Lab {
    fn seen(&self) -> Vec<(String, String, String)> {
        self.seen
            .lock()
            .map_or_else(|_| Vec::new(), |seen| seen.to_vec())
    }
}

async fn lab_answer(State(lab): State<Lab>, request: Request) -> Response {
    let host = request
        .headers()
        .get(header::HOST)
        .and_then(|value| value.to_str().ok())
        .unwrap_or_default()
        .to_owned();
    let path = request.uri().path().to_owned();
    if let Ok(mut seen) = lab.seen.lock() {
        seen.push((request.method().to_string(), host, path.clone()));
    }
    match path.as_str() {
        "/.nv-lab/txt/_nebulavisory-challenge.shop.test" => r#"["nv1=ID.TOKEN"]"#.into_response(),
        "/.nv-lab/txt/bad.shop.test" => "not json".into_response(),
        "/.well-known/nebulavisory-verification/ID" => "TOKEN".into_response(),
        "/.well-known/nebulavisory-verification/MOVED" => (
            StatusCode::FOUND,
            [(
                header::LOCATION,
                format!(
                    "http://127.0.0.1:{}/.well-known/nebulavisory-verification/ID",
                    lab.port
                ),
            )],
        )
            .into_response(),
        "/.well-known/nebulavisory-verification/BIG" => "x".repeat(5000).into_response(),
        "/" => (
            [
                (
                    header::STRICT_TRANSPORT_SECURITY,
                    HeaderValue::from_static("max-age=1"),
                ),
                (
                    header::X_FRAME_OPTIONS,
                    HeaderValue::from_bytes(b"DENY\xff")
                        .unwrap_or(HeaderValue::from_static("never")),
                ),
            ],
            "",
        )
            .into_response(),
        "/.nv-lab/certificate" => {
            json!({ "subject": "CN=shop.test", "notAfter": "2027-01-01T00:00:00Z" })
                .to_string()
                .into_response()
        }
        _ => StatusCode::NOT_FOUND.into_response(),
    }
}

#[tokio::test]
async fn loopback_asks_only_its_port_with_the_site_in_host() -> Outcome {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let port = listener.local_addr()?.port();
    let lab = Lab {
        port,
        seen: Arc::default(),
    };
    let app = Router::new().fallback(lab_answer).with_state(lab.clone());
    let server = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    let probe = Loopback::new(port);

    let dns = challenge(&probe, Method::DnsTxt, "shop.test", "ID").await;
    assert_eq!(dns.answer, found(&["nv1=ID.TOKEN"]));
    assert_eq!(
        lab.seen(),
        [(
            "GET".to_owned(),
            "shop.test".to_owned(),
            "/.nv-lab/txt/_nebulavisory-challenge.shop.test".to_owned()
        )]
    );
    assert_eq!(
        challenge(&probe, Method::HttpsWellKnown, "shop.test", "ID")
            .await
            .answer,
        found(&["TOKEN"])
    );

    // A redirect is nothing read, and it is not followed.
    let before = lab.seen().len();
    assert_eq!(
        challenge(&probe, Method::HttpsWellKnown, "shop.test", "MOVED")
            .await
            .answer,
        Answer::Unavailable
    );
    let after: Vec<String> = lab
        .seen()
        .into_iter()
        .skip(before)
        .map(|(_, _, path)| path)
        .collect();
    assert_eq!(after, ["/.well-known/nebulavisory-verification/MOVED"]);

    assert_eq!(
        challenge(&probe, Method::HttpsWellKnown, "shop.test", "BIG")
            .await
            .answer,
        Answer::Unavailable
    );
    assert_eq!(
        probe.txt("shop.test", "bad.shop.test").await,
        Answer::Unavailable,
        "not a list of strings"
    );
    assert_eq!(
        probe.txt("shop.test", "unknown.shop.test").await,
        Answer::Absent
    );

    let Observed::Recorded(headers) = observe(&probe, Class::SecurityHeaders, "shop.test").await
    else {
        return Err("the lab's headers were not recorded".into());
    };
    assert_eq!(
        headers,
        json!({
            "status": 200,
            "headers": { "strict-transport-security": "max-age=1", "x-frame-options": "DENY\u{fffd}" },
            "cut": ["x-frame-options"],
        }),
        "a header that is not text was sent all the same"
    );
    assert_eq!(
        observe(&probe, Class::TlsCertificate, "shop.test").await,
        Observed::Recorded(
            json!({ "subject": "CN=shop.test", "notAfter": "2027-01-01T00:00:00Z" })
        )
    );
    assert!(
        lab.seen()
            .iter()
            .all(|(method, host, _)| method == "GET" && host == "shop.test"),
        "only GETs, each for the site it was asked about: {:?}",
        lab.seen()
    );

    server.abort();
    let _ = server.await;
    let closed = Loopback::new(port);
    assert_eq!(
        challenge(&closed, Method::DnsTxt, "shop.test", "ID")
            .await
            .answer,
        Answer::Unavailable
    );
    assert_eq!(
        observe(&closed, Class::TlsCertificate, "shop.test").await,
        Observed::Unavailable
    );
    Ok(())
}

#[test]
fn every_site_refusal_has_its_code() {
    let targets = [
        TargetRefusal::Empty,
        TargetRefusal::TooLong,
        TargetRefusal::Userinfo,
        TargetRefusal::Path,
        TargetRefusal::IpLiteral,
        TargetRefusal::Port,
        TargetRefusal::Wildcard,
        TargetRefusal::TrailingDot,
        TargetRefusal::Character,
        TargetRefusal::LabelLength,
        TargetRefusal::Hyphen,
        TargetRefusal::SingleLabel,
        TargetRefusal::TopLevel,
        TargetRefusal::Reserved,
        TargetRefusal::LabOnly,
    ];
    let denials = [
        Denial::Removed,
        Denial::NotVerified,
        Denial::ProofExpired,
        Denial::ScopeExpansion,
        Denial::NoPolicy,
        Denial::PolicyExpired,
        Denial::ClassNotAllowed,
        Denial::TooSoon,
        Denial::BudgetSpent,
    ];
    let refusals: Vec<Refusal> = targets
        .map(Refusal::Target)
        .into_iter()
        .chain(denials.map(Refusal::Denied))
        .chain([
            Refusal::Exists,
            Refusal::Limit,
            Refusal::DailyLimit,
            Refusal::VerificationUnderWay,
            Refusal::VerificationLimit,
            Refusal::ReadsUnderWay,
            Refusal::ReadLimit,
            Refusal::Suspended,
            Refusal::MethodUnfit,
            Refusal::Terms,
            Refusal::NotVerified,
            Refusal::TicketUsed,
            Refusal::Stale,
        ])
        .collect();
    let mut codes = BTreeSet::new();
    for refusal in refusals {
        let (status, code, message) = refusal_of(refusal);
        assert_eq!(
            code,
            format!(
                "SITE_{}",
                refusal.reason().trim_start_matches("site_").to_uppercase()
            )
        );
        let expected = match refusal {
            Refusal::Target(_) | Refusal::MethodUnfit | Refusal::Terms => StatusCode::BAD_REQUEST,
            Refusal::Denied(Denial::TooSoon | Denial::BudgetSpent)
            | Refusal::DailyLimit
            | Refusal::VerificationLimit
            | Refusal::ReadLimit
            | Refusal::ReadsUnderWay => StatusCode::TOO_MANY_REQUESTS,
            Refusal::Denied(Denial::ScopeExpansion | Denial::ClassNotAllowed)
            | Refusal::Suspended => StatusCode::FORBIDDEN,
            _ => StatusCode::CONFLICT,
        };
        assert_eq!(status, expected, "{code}");
        assert!(
            message.ends_with('.') && !message.contains(code),
            "{code}: a sentence, not the code"
        );
        assert!(codes.insert(code), "{code} is one refusal's only");
    }
    assert_eq!(codes.len(), 37);
}

#[test]
fn an_observation_is_ended_as_abandoned_only_once_no_request_can_record_it() {
    let timeout = nv_control_plane::Limits::DEFAULT.request_timeout;
    assert!(
        Duration::from_secs(nv_authority_pg::sites::ABANDONED_SECONDS.into()) > timeout,
        "the sweep waits past every observe the plane could still finish"
    );
    assert!(
        Duration::from_secs(nv_authority_pg::sites::UNDER_WAY_SECONDS.into()) > timeout,
        "no read still being made is taken for one that died"
    );
    const {
        assert!(
            READS_AT_ONCE < nv_control_plane::Limits::DEFAULT.concurrency,
            "reads never take every place the plane's requests have"
        );
    }
    assert!(
        DEADLINE.saturating_add(Duration::from_secs(2)) < timeout,
        "the probe's read and the store's steps fit the request"
    );
}
