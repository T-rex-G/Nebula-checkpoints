//! A site's passive findings (ADR-118), as `site_findings::findings` judges
//! them from the latest recorded observation of each class: a certificate
//! expired, expiring, or not naming the site; a landing page without its
//! security headers; a domain's email policy missing, doubled, permissive or
//! only monitoring. Pure: the time is given, never read. Every name is a
//! testing one.

// Each test is one scenario, read top to bottom.
#![allow(clippy::too_many_lines)]

use nv_authority::session::Instant;
use nv_authority_pg::site_findings::{
    RULES_VERSION, Severity, covers, findings, rfc3339_micros, unjudged,
};
use nv_authority_pg::sites::ObservationView;
use serde_json::{Value, json};

const AT: &str = "2026-12-21T00:00:00Z";
const NOW: &str = "2027-01-01T00:00:00Z";
const HOST: &str = "www.example.com";

const OBSERVATION: &str = "00000000-0000-4000-8000-000000000050";

fn seen(class: &str, result: Value) -> ObservationView {
    ObservationView {
        observation_id: OBSERVATION.to_owned(),
        policy_id: "00000000-0000-4000-8000-000000000051".to_owned(),
        epoch: 2,
        class: class.to_owned(),
        observed_at: AT.to_owned(),
        result,
    }
}

fn now() -> Instant {
    Instant::from_micros(rfc3339_micros(NOW).unwrap_or_default())
}

fn rules(target: &str, observations: &[ObservationView]) -> Vec<(&'static str, Severity)> {
    findings(target, observations, now())
        .into_iter()
        .map(|finding| (finding.rule, finding.severity))
        .collect()
}

fn certificate(not_after: &str) -> ObservationView {
    seen(
        "tls_certificate",
        json!({ "notAfter": not_after, "names": [HOST] }),
    )
}

/// A JSON object of the given fields, each moved in.
fn object<const N: usize>(fields: [(&str, Value); N]) -> Value {
    Value::Object(
        fields
            .into_iter()
            .map(|(name, value)| (name.to_owned(), value))
            .collect(),
    )
}

fn headers(status: Value, headers: Value) -> ObservationView {
    seen(
        "security_headers",
        object([("status", status), ("headers", headers)]),
    )
}

fn email(spf: Value, dmarc: Value) -> ObservationView {
    seen("dns_email_policy", object([("spf", spf), ("dmarc", dmarc)]))
}

#[test]
fn rfc3339_is_read_strictly() {
    for (text, micros) in [
        ("1970-01-01T00:00:00Z", 0),
        ("1970-01-01T00:00:01.5Z", 1_500_000),
        ("1970-01-01T00:00:00.000000001Z", 0),
        ("1970-01-01T01:00:00+01:00", 0),
        ("1969-12-31T23:00:00-01:00", 0),
        ("1970-01-01T00:00:00+00:00", 0),
        ("2000-02-29T00:00:00Z", 951_782_400_000_000),
        ("2026-12-21T10:20:30Z", 1_797_848_430_000_000),
    ] {
        assert_eq!(rfc3339_micros(text), Some(micros), "{text}");
    }
    assert!(
        rfc3339_micros("2024-02-29T23:59:60Z").is_some(),
        "a leap second"
    );
    for text in [
        "2027-02-29T00:00:00Z",
        "1900-02-29T00:00:00Z",
        "2027-04-31T00:00:00Z",
        "2027-13-01T00:00:00Z",
        "2027-00-01T00:00:00Z",
        "2027-01-00T00:00:00Z",
        "2027-01-01",
        "2027-01-01T00:00:00",
        "2027-01-01T24:00:00Z",
        "2027-01-01T00:60:00Z",
        "2027-01-01T00:00:61Z",
        "2027-01-01T00:00:00.Z",
        "2027-01-01T00:00:00.1234567890Z",
        "2027-01-01T00:00:00+1:00",
        "2027-01-01T00:00:00+24:00",
        "2027-01-01T00:00:00+01:60",
        "2027-01-01t00:00:00z",
        "2027-01-01 00:00:00Z",
        "+027-01-01T00:00:00Z",
        "2027-01-01T00:00:00Zjunk",
        "",
        "2027-01-01T00:00:00+0100",
        "\u{ff12}\u{ff10}\u{ff12}\u{ff17}-01-01T00:00:00Z",
        "now",
        "today",
    ] {
        assert_eq!(rfc3339_micros(text), None, "{text}");
    }
}

#[test]
fn a_certificate_expires_at_now_and_is_expiring_within_14_then_30_days() {
    for (not_after, expected) in [
        (
            "2027-01-01T00:00:00Z",
            Some(("certificate_expired", Severity::High)),
        ),
        (
            "2026-12-31T23:59:59.999999Z",
            Some(("certificate_expired", Severity::High)),
        ),
        (
            "2027-01-01T00:00:00.000001Z",
            Some(("certificate_expiring", Severity::Medium)),
        ),
        (
            "2027-01-15T00:00:00Z",
            Some(("certificate_expiring", Severity::Medium)),
        ),
        (
            "2027-01-15T00:00:00.000001Z",
            Some(("certificate_expiring_soon", Severity::Low)),
        ),
        (
            "2027-01-31T00:00:00Z",
            Some(("certificate_expiring_soon", Severity::Low)),
        ),
        ("2027-01-31T00:00:00.000001Z", None),
        ("2099-01-01T00:00:00Z", None),
    ] {
        assert_eq!(
            rules(HOST, &[certificate(not_after)]),
            expected.into_iter().collect::<Vec<_>>(),
            "notAfter {not_after}: at most one expiry finding"
        );
    }
    let expired = findings(HOST, &[certificate(NOW)], now());
    assert!(
        expired
            .iter()
            .all(|finding| finding.evidence == format!("notAfter {NOW}")
                && finding.class == "tls_certificate"
                && finding.observed_at == AT),
        "{expired:?}"
    );
}

#[test]
fn an_unreadable_or_absent_not_after_gives_no_expiry_finding() {
    for not_after in [json!("2000-01-01"), json!("garbage"), json!(7), Value::Null] {
        let observed = seen(
            "tls_certificate",
            json!({ "notAfter": not_after, "names": [HOST] }),
        );
        assert_eq!(rules(HOST, &[observed]), [], "{not_after}");
    }
    assert_eq!(
        rules(HOST, &[seen("tls_certificate", json!({ "names": [HOST] }))]),
        []
    );
    assert_eq!(
        rules(HOST, &[seen("tls_certificate", json!({}))]),
        [],
        "no names: no name finding either"
    );
}

#[test]
fn a_wildcard_covers_one_label_and_case_is_ignored() {
    assert!(covers("*.example.com", "www.example.com"));
    assert!(!covers("*.example.com", "a.b.example.com"));
    assert!(!covers("*.example.com", "example.com"));
    assert!(covers("WWW.Example.COM", "www.example.com"));
    assert!(covers("*.EXAMPLE.com", "www.example.com"));
    assert!(!covers("w*.example.com", "www.example.com"));
    assert!(!covers("*.", "www.example.com"));
    assert!(!covers("example.com.", "example.com"));

    let far = "2099-01-01T00:00:00Z";
    let wide = seen(
        "tls_certificate",
        json!({ "names": ["*.example.com"], "notAfter": far }),
    );
    let mismatch = findings("a.b.example.com", &[wide], now());
    assert_eq!(
        mismatch
            .iter()
            .map(|finding| (finding.rule, finding.severity, finding.evidence.as_str()))
            .collect::<Vec<_>>(),
        [(
            "certificate_name_mismatch",
            Severity::High,
            "a.b.example.com is not among: *.example.com"
        )]
    );
    let named = seen(
        "tls_certificate",
        json!({ "names": ["other.example", "*.EXAMPLE.COM"], "notAfter": far }),
    );
    assert_eq!(rules(HOST, &[named]), []);
    let mismatch = vec![("certificate_name_mismatch", Severity::High)];
    for (names, expected) in [
        (json!([]), mismatch),
        (json!(["other.example", 1]), vec![]),
        (json!("www.example.com"), vec![]),
    ] {
        let unnamed = seen(
            "tls_certificate",
            json!({ "names": names, "notAfter": far }),
        );
        assert_eq!(rules(HOST, &[unnamed]), expected, "{names}");
    }
}

#[test]
fn headers_are_judged_only_on_a_2xx_answer() {
    let missing = [
        ("hsts_missing", Severity::Medium),
        ("csp_missing", Severity::Low),
        ("framing_unrestricted", Severity::Low),
        ("nosniff_missing", Severity::Low),
    ];
    for status in [200, 204, 299] {
        assert_eq!(
            rules(HOST, &[headers(json!(status), json!({}))]),
            missing,
            "{status}"
        );
    }
    for status in [199, 300, 301, 404, 500] {
        assert_eq!(
            rules(HOST, &[headers(json!(status), json!({}))]),
            [],
            "{status}"
        );
    }
    for malformed in [
        json!({ "status": "200", "headers": {} }),
        json!({ "status": 200 }),
        json!({ "headers": {} }),
        json!({ "status": 200, "headers": [] }),
        json!({ "status": -1, "headers": {} }),
    ] {
        assert_eq!(
            rules(HOST, &[seen("security_headers", malformed.clone())]),
            [],
            "{malformed}"
        );
    }
    let good = headers(
        json!(200),
        json!({
            "strict-transport-security": "max-age=31536000; includeSubDomains",
            "content-security-policy": "default-src 'self'",
            "x-content-type-options": "nosniff",
            "x-frame-options": "DENY",
        }),
    );
    assert_eq!(rules(HOST, &[good]), []);
}

#[test]
fn hsts_under_180_days_or_unreadable_is_short() {
    let with = |hsts: &str| {
        headers(
            json!(200),
            json!({
                "strict-transport-security": hsts,
                "content-security-policy": "frame-ancestors 'none'",
                "x-content-type-options": "nosniff",
            }),
        )
    };
    let short = [("hsts_short", Severity::Low)];
    for hsts in [
        "max-age=15552000",
        "MAX-AGE = 15552000 ; preload",
        "max-age=\"15552000\"",
    ] {
        assert_eq!(rules(HOST, &[with(hsts)]), [], "{hsts}");
    }
    for hsts in [
        "max-age=15551999",
        "max-age=\"15551999\"",
        "includeSubDomains",
        "max-age=",
        "max-age=abc",
        "max-age=-1",
        "max-age=99999999999999999999999",
    ] {
        assert_eq!(rules(HOST, &[with(hsts)]), short, "{hsts}");
    }
    let evidence: Vec<String> = findings(HOST, &[with("max-age=15551999")], now())
        .into_iter()
        .map(|finding| finding.evidence)
        .collect();
    assert_eq!(evidence, ["strict-transport-security: max-age=15551999"]);
}

#[test]
fn nosniff_and_framing() {
    let hsts = "max-age=31536000";
    let csp = "default-src 'self'; frame-ancestors 'none'";
    let only = |found: Vec<(&'static str, Severity)>| -> Vec<&'static str> {
        found.into_iter().map(|(rule, _)| rule).collect()
    };
    let sniffing = |value: &str| {
        headers(
            json!(200),
            json!({ "strict-transport-security": hsts, "content-security-policy": csp, "x-content-type-options": value }),
        )
    };
    assert_eq!(
        only(rules(HOST, &[sniffing("NoSniff ")])),
        Vec::<&str>::new()
    );
    assert_eq!(only(rules(HOST, &[sniffing("sniff")])), ["nosniff_missing"]);
    let evidence: Vec<String> = findings(HOST, &[sniffing("sniff")], now())
        .into_iter()
        .map(|finding| finding.evidence)
        .collect();
    assert_eq!(evidence, ["x-content-type-options: sniff"]);

    let framed = |policy: &str| {
        headers(
            json!(200),
            json!({ "strict-transport-security": hsts, "content-security-policy": policy, "x-content-type-options": "nosniff" }),
        )
    };
    assert_eq!(
        only(rules(
            HOST,
            &[framed("default-src 'self'; FRAME-ANCESTORS")]
        )),
        Vec::<&str>::new()
    );
    assert_eq!(
        only(rules(HOST, &[framed("default-src 'self' frame-ancestors")])),
        ["framing_unrestricted"],
        "a source named frame-ancestors is not the directive"
    );
    let refused_framing = headers(
        json!(200),
        json!({ "strict-transport-security": hsts, "x-frame-options": "SAMEORIGIN", "x-content-type-options": "nosniff" }),
    );
    assert_eq!(only(rules(HOST, &[refused_framing])), ["csp_missing"]);
}

#[test]
fn email_policy_rules() {
    assert_eq!(
        rules("example.com", &[email(json!([]), json!([]))]),
        [
            ("dmarc_missing", Severity::Medium),
            ("spf_missing", Severity::Medium)
        ]
    );
    let loose = email(
        json!(["v=spf1 -all", "v=spf1 +ALL"]),
        json!(["v=DMARC1; P=None; rua=mailto:a@example.com"]),
    );
    let judged = findings("example.com", &[loose], now());
    assert_eq!(
        judged
            .iter()
            .map(|finding| (finding.rule, finding.severity))
            .collect::<Vec<_>>(),
        [
            ("spf_permissive", Severity::High),
            ("spf_multiple", Severity::Medium),
            ("dmarc_monitor_only", Severity::Low),
        ]
    );
    let evidence = |rule: &str| {
        judged
            .iter()
            .find(|finding| finding.rule == rule)
            .map(|finding| finding.evidence.clone())
    };
    assert_eq!(evidence("spf_permissive").as_deref(), Some("v=spf1 +ALL"));
    assert_eq!(evidence("spf_multiple").as_deref(), Some("2 SPF records"));

    let permissive = |record: &str| {
        rules(
            "example.com",
            &[email(json!([record]), json!(["v=DMARC1; p=reject"]))],
        )
        .contains(&("spf_permissive", Severity::High))
    };
    for record in ["v=spf1 mx all", "v=spf1 all include:_spf.example.com"] {
        assert!(permissive(record), "{record}");
    }
    for record in [
        "v=spf1 mx ~all",
        "v=spf1 -all",
        "v=spf1 ?all",
        "v=spf1 include:all.example.com -all",
    ] {
        assert!(!permissive(record), "{record}");
    }
    for dmarc in ["v=DMARC1; p=reject; sp=none", "v=DMARC1; p=quarantine"] {
        assert_eq!(
            rules(
                "example.com",
                &[email(json!(["v=spf1 -all"]), json!([dmarc]))]
            ),
            [],
            "{dmarc}"
        );
    }
    assert_eq!(
        rules(
            "example.com",
            &[seen(
                "dns_email_policy",
                json!({ "spf": "v=spf1", "dmarc": null })
            )]
        ),
        []
    );
    assert_eq!(
        rules("example.com", &[seen("dns_email_policy", json!({}))]),
        []
    );
    assert_eq!(
        rules("example.com", &[email(json!([1]), json!([]))]),
        [("dmarc_missing", Severity::Medium)],
        "a list not all of text is not an empty one"
    );
}

#[test]
fn findings_are_ordered_high_first_then_by_rule_and_evidence_is_bounded() {
    let record = format!("v=spf1 {} +all", "\u{e9}".repeat(150));
    let observations = [
        email(json!([record]), json!([])),
        seen(
            "tls_certificate",
            json!({ "notAfter": NOW, "names": [HOST] }),
        ),
    ];
    let found = findings("example.com", &observations, now());
    assert_eq!(
        found
            .iter()
            .map(|finding| (finding.rule, finding.class))
            .collect::<Vec<_>>(),
        [
            ("certificate_expired", "tls_certificate"),
            ("certificate_name_mismatch", "tls_certificate"),
            ("spf_permissive", "dns_email_policy"),
            ("dmarc_missing", "dns_email_policy"),
        ]
    );
    let evidence = found
        .iter()
        .find(|finding| finding.rule == "spf_permissive")
        .map_or_else(String::new, |finding| finding.evidence.clone());
    assert!((199..=200).contains(&evidence.len()), "{}", evidence.len());
    assert!(record.starts_with(&evidence), "cut at a character's edge");
    assert_eq!(
        found
            .first()
            .map(serde_json::to_value)
            .transpose()
            .ok()
            .flatten(),
        Some(json!({
            "findingId": format!("tls_certificate/certificate_end/{NOW}"), "observationId": OBSERVATION,
            "rulesVersion": RULES_VERSION,
            "rule": "certificate_expired", "class": "tls_certificate", "severity": "high",
            "evidence": format!("notAfter {NOW}"), "observedAt": AT,
        }))
    );
}

#[test]
fn a_finding_keeps_its_id_while_it_is_the_same_problem() {
    let ids = |observations: &[ObservationView], at: &str| -> Vec<(String, &'static str)> {
        let at = Instant::from_micros(rfc3339_micros(at).unwrap_or_default());
        findings(HOST, observations, at)
            .into_iter()
            .map(|finding| (finding.finding_id, finding.rule))
            .collect()
    };
    let end = "2027-01-20T00:00:00Z";
    let one = format!("tls_certificate/certificate_end/{end}");
    for (at, rule) in [
        ("2027-01-01T00:00:00Z", "certificate_expiring_soon"),
        ("2027-01-10T00:00:00Z", "certificate_expiring"),
        ("2027-01-21T00:00:00Z", "certificate_expired"),
    ] {
        assert_eq!(
            ids(&[certificate(end)], at),
            [(one.clone(), rule)],
            "the same certificate ends, whenever it is judged"
        );
    }
    assert_ne!(
        ids(&[certificate("2027-01-20T00:00:01Z")], NOW),
        ids(&[certificate(end)], NOW),
        "another certificate is another finding"
    );
    let mut later = headers(json!(200), json!({}));
    later.observation_id = "00000000-0000-4000-8000-000000000052".to_owned();
    assert_eq!(
        ids(&[headers(json!(200), json!({}))], NOW),
        ids(&[later], NOW),
        "read again, still missing: the same findings"
    );
    let mut all: Vec<String> = ids(&[headers(json!(200), json!({})), certificate(end)], NOW)
        .into_iter()
        .map(|(id, _)| id)
        .collect();
    let found = all.len();
    all.sort();
    all.dedup();
    assert_eq!((found, all.len()), (5, 5), "no two share one: {all:?}");
}

#[test]
fn a_certificate_from_tomorrow_is_not_valid_yet() {
    let from = |not_before: &str| {
        seen(
            "tls_certificate",
            json!({ "notBefore": not_before, "notAfter": "2099-01-01T00:00:00Z", "names": [HOST] }),
        )
    };
    let early = findings(HOST, &[from("2027-01-01T00:00:01Z")], now());
    assert_eq!(
        early
            .iter()
            .map(|finding| (finding.rule, finding.severity, finding.evidence.as_str()))
            .collect::<Vec<_>>(),
        [(
            "certificate_not_yet_valid",
            Severity::High,
            "notBefore 2027-01-01T00:00:01Z"
        )]
    );
    assert_eq!(rules(HOST, &[from(NOW)]), [], "valid from its first moment");
}

/// Every header the rules ask for, sent well, with `change` laid over it.
fn answered(change: &[(&str, &str)], cut: Option<&[&str]>) -> ObservationView {
    let mut sent: serde_json::Map<String, Value> = [
        ("strict-transport-security", "max-age=31536000"),
        ("content-security-policy", "default-src 'self'"),
        ("x-content-type-options", "nosniff"),
        ("x-frame-options", "DENY"),
    ]
    .iter()
    .chain(change)
    .map(|(name, value)| ((*name).to_owned(), Value::from(*value)))
    .collect();
    sent.retain(|_, value| value != "absent");
    let mut result = serde_json::Map::from_iter([
        ("status".to_owned(), json!(200)),
        ("headers".to_owned(), Value::Object(sent)),
    ]);
    if let Some(cut) = cut {
        result.insert("cut".to_owned(), json!(cut));
    }
    seen("security_headers", Value::Object(result))
}

fn reasons(observations: &[ObservationView]) -> Vec<(&'static str, &'static str)> {
    unjudged(observations)
        .into_iter()
        .map(|one| (one.class, one.reason))
        .collect()
}

#[test]
fn a_check_that_could_not_be_judged_is_named_and_never_reads_as_clean() {
    for status in [199, 300, 301, 404, 500] {
        assert_eq!(
            reasons(&[headers(json!(status), json!({}))]),
            [("security_headers", "home_page_status")],
            "{status}"
        );
    }
    let (since, far) = (AT, "2099-01-01T00:00:00Z");
    let whole = json!({ "notBefore": since, "notAfter": far, "names": [HOST] });
    for (result, expected) in [
        (whole, vec![]),
        (
            json!({ "notBefore": since, "names": [HOST] }),
            vec![("tls_certificate", "certificate_end")],
        ),
        (
            json!({ "notBefore": since, "notAfter": "soon", "names": [HOST] }),
            vec![("tls_certificate", "certificate_end")],
        ),
        (
            json!({ "notBefore": "once", "notAfter": far, "names": [HOST] }),
            vec![("tls_certificate", "certificate_start")],
        ),
        (
            json!({ "notBefore": since, "notAfter": far }),
            vec![("tls_certificate", "certificate_names")],
        ),
        (
            json!({}),
            vec![
                ("tls_certificate", "certificate_end"),
                ("tls_certificate", "certificate_names"),
                ("tls_certificate", "certificate_start"),
            ],
        ),
    ] {
        let observed = [seen("tls_certificate", result.clone())];
        assert_eq!(reasons(&observed), expected, "{result}");
        assert_eq!(rules(HOST, &observed), [], "{result}");
    }
    for (result, expected) in [
        (json!({}), vec![]),
        (json!({ "spf": "v=spf1 -all", "dmarc": null }), vec![]),
        (
            json!({ "spf": [1], "dmarc": ["v=DMARC1; p=reject"] }),
            vec![],
        ),
        (
            json!({ "spf": ["v=spf1 -all"], "dmarc": ["v=DMARC1; p=none", null] }),
            vec![],
        ),
        (
            json!({ "spf": [] }),
            vec![("spf_missing", Severity::Medium)],
        ),
    ] {
        let observed = [seen("dns_email_policy", result.clone())];
        assert_eq!(
            reasons(&observed),
            [("dns_email_policy", "email_records")],
            "{result}"
        );
        assert_eq!(rules("example.com", &observed), expected, "{result}");
    }
    assert_eq!(
        reasons(&[
            answered(&[], None),
            email(json!([]), json!([])),
            seen("open_ports", json!({}))
        ]),
        [],
        "read and judged, or no check of ours"
    );
}

#[test]
fn a_fact_kept_in_part_is_not_judged_as_the_whole() {
    const CSP: &str = "content-security-policy";
    let unframed = [("x-frame-options", "absent")];
    // The directive may be in the part not kept: no claim that any site may frame this one.
    let cut = [answered(&unframed, Some(&[CSP]))];
    assert_eq!(rules(HOST, &cut), []);
    assert_eq!(reasons(&cut), [("security_headers", "fact_cut")]);
    // The same policy, whole, does show it.
    let entire = [answered(&unframed, None)];
    assert_eq!(
        rules(HOST, &entire),
        [("framing_unrestricted", Severity::Low)]
    );
    assert_eq!(reasons(&entire), []);
    // What the part kept, or another header, settles is judged.
    let kept = [
        ("x-frame-options", "absent"),
        (CSP, "frame-ancestors 'self'"),
    ];
    for change in [&kept[..], &[]] {
        let settled = [answered(change, Some(&[CSP]))];
        assert_eq!(
            (rules(HOST, &settled), reasons(&settled)),
            (vec![], vec![]),
            "{change:?}"
        );
    }
    let hsts = "strict-transport-security";
    let long = [answered(&[(hsts, "includeSubDomains")], Some(&[hsts]))];
    assert_eq!(rules(HOST, &long), []);
    assert_eq!(reasons(&long), [("security_headers", "fact_cut")]);

    // A header that was sent and could not be kept is never a missing one.
    for name in [hsts, CSP, "x-content-type-options", "x-frame-options"] {
        let unread = [answered(&[(name, "absent")], Some(&[name]))];
        assert_eq!(rules(HOST, &unread), [], "{name}");
        assert_eq!(
            reasons(&unread),
            [("security_headers", "fact_cut")],
            "{name}"
        );
    }

    let mut record = email(
        json!(["v=spf1 ip4:192.0.2.1"]),
        json!(["v=DMARC1; p=reject"]),
    );
    if let Some(result) = record.result.as_object_mut() {
        result.insert("cut".to_owned(), json!(["spf"]));
    }
    assert_eq!(
        reasons(&[record]),
        [("dns_email_policy", "fact_cut")],
        "a term past the cut may pass every sender"
    );
    // One published and not kept at all is never a missing one.
    let unkept = seen(
        "dns_email_policy",
        json!({ "spf": [], "dmarc": [], "cut": ["spf", "dmarc"] }),
    );
    assert_eq!(rules("example.com", std::slice::from_ref(&unkept)), []);
    assert_eq!(reasons(&[unkept]), [("dns_email_policy", "fact_cut")]);
}

#[test]
fn framing_is_limited_by_what_browsers_honour() {
    let framed = |change: &[(&str, &str)]| -> Vec<&'static str> {
        rules(HOST, &[answered(change, None)])
            .into_iter()
            .map(|(rule, _)| rule)
            .collect()
    };
    for value in ["DENY", "sameorigin", " SameOrigin "] {
        assert_eq!(framed(&[("x-frame-options", value)]), [""; 0], "{value}");
    }
    for value in ["ALLOW-FROM https://a.example", "ALLOWALL", "", "DENY, DENY"] {
        assert_eq!(
            framed(&[("x-frame-options", value)]),
            ["framing_unrestricted"],
            "{value}"
        );
    }
    assert_eq!(
        framed(&[
            ("x-frame-options", "absent"),
            (
                "content-security-policy",
                "default-src 'self', frame-ancestors 'none'"
            )
        ]),
        [""; 0],
        "two policies sent, the second limits framing"
    );
}

#[test]
fn more_than_one_dmarc_record_is_none() {
    let judged = findings(
        "example.com",
        &[email(
            json!(["v=spf1 -all"]),
            json!(["v=DMARC1; p=reject", "v=DMARC1; p=quarantine"]),
        )],
        now(),
    );
    assert_eq!(
        judged
            .iter()
            .map(|finding| (finding.rule, finding.severity, finding.evidence.as_str()))
            .collect::<Vec<_>>(),
        [("dmarc_multiple", Severity::Medium, "2 DMARC records")]
    );
}

#[test]
fn an_unknown_class_shows_nothing() {
    assert_eq!(rules(HOST, &[seen("open_ports", json!({ "spf": [] }))]), []);
    assert_eq!(rules(HOST, &[]), []);
}
