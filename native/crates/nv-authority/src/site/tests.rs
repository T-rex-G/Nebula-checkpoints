// A table of cases is one scenario, read top to bottom.
#![allow(clippy::too_many_lines)]

use super::*;

const ID: &str = "0f1c2a40-9a0b-4c2e-8f3d-0c5b6a7e8f95";
const OTHER_ID: &str = "1f1c2a40-9a0b-4c2e-8f3d-0c5b6a7e8f95";
/// A token of the one accepted shape (43 base64url characters), and another.
const TOKEN: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
const OTHER: &str = "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB";
const NOW: i64 = 10_000_000_000;
const HOUR: i64 = 3_600_000_000;
const DOMAIN: &str = "example.com";
const HOST: &str = "www.example.com";

/// 038's audit reason shape: `^[a-z][a-z0-9_]{0,63}$`.
fn audit_shaped(reason: &str) -> bool {
    let mut chars = reason.chars();
    chars.next().is_some_and(|first| first.is_ascii_lowercase())
        && reason.len() <= 64
        && chars.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_')
}

fn challenge<'a>(
    method: Method,
    target: &'a str,
    digest: &'a str,
    consumed: bool,
) -> Challenge<'a> {
    Challenge {
        challenge_id: ID,
        target,
        method,
        token_digest: digest,
        expires_at: Instant::from_micros(NOW + 1),
        consumed,
    }
}

fn evidence(method: Method, target: &str, id: &str, answer: Answer) -> Evidence {
    Evidence {
        method,
        location: location(method, target, id),
        answer,
    }
}

fn dns_value(id: &str, token: &str) -> Vec<u8> {
    format!("nv1={id}.{token}").into_bytes()
}

#[test]
fn every_refusal_of_a_target_names_its_reason() {
    let too_long = [
        "a".repeat(63),
        "a".repeat(63),
        "a".repeat(63),
        "a".repeat(63),
    ]
    .join(".");
    let long_label = format!("{}.com", "a".repeat(64));
    // An IPv4 address to `inet_aton` and a URL parser, whatever its last part is written in.
    for address in [
        "127.0.0.0x1",
        "169.254.169.0xfe",
        "0x7f.0x1",
        "0177.0.0.0x1",
        "example.0x",
        "example.c0m",
        "example.a-b",
    ] {
        assert_eq!(
            canonical(address, Policy::Customer),
            Err(TargetRefusal::TopLevel),
            "{address}"
        );
    }
    for private in [
        "x.localdomain",
        "db.intranet",
        "db.lan",
        "db.home",
        "db.corp",
        "x.onion",
        "x.alt",
    ] {
        for policy in [Policy::Customer, Policy::LocalLab] {
            assert_eq!(
                canonical(private, policy),
                Err(TargetRefusal::Reserved),
                "{private}"
            );
        }
    }
    let cases: [(&str, Policy, TargetRefusal); 34] = [
        ("", Policy::Customer, TargetRefusal::Empty),
        (&too_long, Policy::Customer, TargetRefusal::TooLong),
        (
            "user@example.com",
            Policy::Customer,
            TargetRefusal::Userinfo,
        ),
        (
            "user:pw@example.com",
            Policy::Customer,
            TargetRefusal::Userinfo,
        ),
        ("example.com/path", Policy::Customer, TargetRefusal::Path),
        ("https://example.com", Policy::Customer, TargetRefusal::Path),
        ("example.com?q", Policy::Customer, TargetRefusal::Path),
        ("example.com#f", Policy::Customer, TargetRefusal::Path),
        ("192.0.2.1", Policy::Customer, TargetRefusal::IpLiteral),
        ("::1", Policy::Customer, TargetRefusal::IpLiteral),
        ("[::1]", Policy::Customer, TargetRefusal::IpLiteral),
        ("2001:db8::1", Policy::Customer, TargetRefusal::IpLiteral),
        ("192.0.2.1:443", Policy::Customer, TargetRefusal::IpLiteral),
        ("example.com:443", Policy::Customer, TargetRefusal::Port),
        ("*.example.com", Policy::Customer, TargetRefusal::Wildcard),
        ("example.com.", Policy::Customer, TargetRefusal::TrailingDot),
        ("exa_mple.com", Policy::Customer, TargetRefusal::Character),
        ("exa mple.com", Policy::Customer, TargetRefusal::Character),
        (
            "ex\u{e4}mple.com",
            Policy::Customer,
            TargetRefusal::Character,
        ),
        ("a..com", Policy::Customer, TargetRefusal::LabelLength),
        (".example.com", Policy::Customer, TargetRefusal::LabelLength),
        (&long_label, Policy::Customer, TargetRefusal::LabelLength),
        ("-example.com", Policy::Customer, TargetRefusal::Hyphen),
        ("example-.com", Policy::Customer, TargetRefusal::Hyphen),
        ("com", Policy::Customer, TargetRefusal::SingleLabel),
        ("example.c", Policy::Customer, TargetRefusal::TopLevel),
        ("example.123", Policy::Customer, TargetRefusal::TopLevel),
        ("localhost", Policy::LocalLab, TargetRefusal::Reserved),
        ("app.localhost", Policy::Customer, TargetRefusal::Reserved),
        ("printer.local", Policy::LocalLab, TargetRefusal::Reserved),
        ("db.internal", Policy::Customer, TargetRefusal::Reserved),
        (
            "1.0.0.127.in-addr.arpa",
            Policy::Customer,
            TargetRefusal::Reserved,
        ),
        ("site.test", Policy::Customer, TargetRefusal::LabOnly),
        ("x.invalid", Policy::Customer, TargetRefusal::LabOnly),
    ];
    for (input, policy, expected) in cases {
        assert_eq!(canonical(input, policy), Err(expected), "{input:?}");
    }
    let mut reasons: Vec<&str> = cases
        .iter()
        .map(|(_, _, refusal)| refusal.reason())
        .collect();
    assert!(
        reasons.iter().all(|reason| audit_shaped(reason)),
        "{reasons:?}"
    );
    reasons.sort_unstable();
    reasons.dedup();
    assert_eq!(reasons.len(), 15, "one reason per refusal");
}

#[test]
fn a_canonical_name_is_lowered_and_otherwise_unchanged() {
    assert_eq!(
        canonical("Example.COM", Policy::Customer),
        Ok(DOMAIN.to_owned())
    );
    for name in ["xn--bcher-kva.ch", "a1-b2.example.org", DOMAIN] {
        assert_eq!(
            canonical(name, Policy::Customer),
            Ok(name.to_owned()),
            "{name}"
        );
    }
    let longest = [
        "a".repeat(63),
        "a".repeat(63),
        "a".repeat(63),
        "a".repeat(61),
    ]
    .join(".");
    assert_eq!(longest.len(), MAX_TARGET_BYTES);
    assert_eq!(
        canonical(&longest, Policy::Customer),
        Ok(longest.clone()),
        "253 bytes is the most"
    );
    for lab in ["site.test", "www.example", "x.invalid"] {
        assert_eq!(
            canonical(lab, Policy::LocalLab),
            Ok(lab.to_owned()),
            "{lab} in the local lab"
        );
    }
    for name in [DOMAIN, "a1-b2.example.org", longest.as_str()] {
        let once = canonical(name, Policy::Customer).unwrap_or_default();
        assert_eq!(
            canonical(&once, Policy::Customer),
            Ok(once.clone()),
            "canonical is idempotent"
        );
    }
}

#[test]
fn a_https_file_never_proves_a_domain() {
    assert!(fits(Method::DnsTxt, SiteKind::Domain));
    assert!(fits(Method::DnsTxt, SiteKind::Host));
    assert!(fits(Method::HttpsWellKnown, SiteKind::Host));
    assert!(!fits(Method::HttpsWellKnown, SiteKind::Domain));
}

#[test]
fn tokens_have_one_shape_and_are_kept_as_their_digest() {
    assert!(is_token(TOKEN));
    assert!(!is_token(&TOKEN[1..]), "42 characters");
    assert!(!is_token(&format!("{TOKEN}A")), "44 characters");
    for bad in ['+', '/', '=', ' '] {
        let token: String = TOKEN.chars().take(42).chain(std::iter::once(bad)).collect();
        assert!(!is_token(&token), "{bad:?}");
    }
    assert_eq!(
        token_digest(b"abc"),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
        "SHA-256, hex"
    );
}

#[test]
fn instructions_put_the_token_where_the_verdict_reads_it() {
    assert_eq!(
        instructions(Method::DnsTxt, DOMAIN, ID, TOKEN),
        Instructions::DnsTxt {
            name: "_nebulavisory-challenge.example.com".to_owned(),
            value: format!("nv1={ID}.{TOKEN}")
        }
    );
    let url = format!("https://www.example.com/.well-known/nebulavisory-verification/{ID}");
    assert_eq!(
        instructions(Method::HttpsWellKnown, HOST, ID, TOKEN),
        Instructions::HttpsWellKnown {
            url: url.clone(),
            body: TOKEN.to_owned()
        }
    );
    assert_eq!(
        location(Method::DnsTxt, DOMAIN, ID),
        "_nebulavisory-challenge.example.com"
    );
    assert_eq!(location(Method::HttpsWellKnown, HOST, ID), url);
}

#[test]
fn every_verdict_is_reached() {
    let digest = token_digest(TOKEN.as_bytes());
    let now = Instant::from_micros(NOW);
    let dns = challenge(Method::DnsTxt, DOMAIN, &digest, false);
    let at = |answer| evidence(Method::DnsTxt, DOMAIN, ID, answer);
    let found = |values: Vec<Vec<u8>>| at(Answer::Found(values));

    assert_eq!(
        verdict(
            &dns,
            DOMAIN,
            &found(vec![b"v=spf1 -all".to_vec(), dns_value(ID, TOKEN)]),
            now
        ),
        Verdict::Verified
    );
    let https = challenge(Method::HttpsWellKnown, HOST, &digest, false);
    let body = |bytes: &[u8]| {
        evidence(
            Method::HttpsWellKnown,
            HOST,
            ID,
            Answer::Found(vec![bytes.to_vec()]),
        )
    };
    assert_eq!(
        verdict(&https, HOST, &body(TOKEN.as_bytes()), now),
        Verdict::Verified
    );

    assert_eq!(
        verdict(&dns, DOMAIN, &at(Answer::Absent), now),
        Verdict::Absent
    );
    assert_eq!(verdict(&dns, DOMAIN, &found(vec![]), now), Verdict::Absent);
    assert_eq!(
        verdict(&dns, DOMAIN, &found(vec![dns_value(ID, OTHER)]), now),
        Verdict::Mismatch,
        "another token"
    );
    assert_eq!(
        verdict(&dns, DOMAIN, &found(vec![b"v=spf1 -all".to_vec()]), now),
        Verdict::Mismatch,
        "no token at all"
    );
    assert_eq!(
        verdict(&dns, DOMAIN, &found(vec![dns_value(OTHER_ID, TOKEN)]), now),
        Verdict::Mismatch,
        "another challenge's id"
    );
    assert_eq!(
        verdict(&https, HOST, &body(format!("{TOKEN}\n").as_bytes()), now),
        Verdict::Mismatch,
        "the body is the token exactly"
    );
    let other_tenant = token_digest(OTHER.as_bytes());
    let replayed = challenge(Method::DnsTxt, DOMAIN, &other_tenant, false);
    assert_eq!(
        verdict(&replayed, DOMAIN, &found(vec![dns_value(ID, TOKEN)]), now),
        Verdict::Mismatch,
        "another workspace's token proves nothing here"
    );

    let right = found(vec![dns_value(ID, TOKEN)]);
    assert_eq!(
        verdict(&dns, DOMAIN, &right, Instant::from_micros(NOW + 1)),
        Verdict::Expired,
        "at expiry"
    );
    assert_eq!(
        verdict(&dns, DOMAIN, &right, Instant::from_micros(NOW + HOUR)),
        Verdict::Expired
    );
    let used = challenge(Method::DnsTxt, DOMAIN, &digest, true);
    assert_eq!(
        verdict(&used, DOMAIN, &right, Instant::from_micros(NOW + HOUR)),
        Verdict::Consumed,
        "consumed before expired"
    );

    assert_eq!(
        verdict(&dns, "other.example.org", &right, now),
        Verdict::WrongTarget,
        "the site's target moved"
    );
    let elsewhere = evidence(
        Method::DnsTxt,
        HOST,
        ID,
        Answer::Found(vec![dns_value(ID, TOKEN)]),
    );
    assert_eq!(
        verdict(&dns, DOMAIN, &elsewhere, now),
        Verdict::WrongTarget,
        "read at another name"
    );
    let by_file = evidence(
        Method::HttpsWellKnown,
        DOMAIN,
        ID,
        Answer::Found(vec![TOKEN.as_bytes().to_vec()]),
    );
    assert_eq!(
        verdict(&dns, DOMAIN, &by_file, now),
        Verdict::WrongTarget,
        "read by another method"
    );

    assert_eq!(
        verdict(&dns, DOMAIN, &at(Answer::Unavailable), now),
        Verdict::Unavailable
    );
}

#[test]
fn unavailable_never_becomes_verified() {
    let digest = token_digest(TOKEN.as_bytes());
    for consumed in [false, true] {
        for now in [NOW, NOW + 1, NOW + HOUR] {
            for site in [DOMAIN, "other.example.org"] {
                for place in [DOMAIN, HOST] {
                    let read = evidence(Method::DnsTxt, place, ID, Answer::Unavailable);
                    let made = verdict(
                        &challenge(Method::DnsTxt, DOMAIN, &digest, consumed),
                        site,
                        &read,
                        Instant::from_micros(now),
                    );
                    assert_ne!(made, Verdict::Verified, "{consumed} {now} {site} {place}");
                }
            }
        }
    }
}

#[test]
fn a_verdict_has_one_outcome_in_048() {
    let outcomes = [
        (Verdict::Verified, Some("verified")),
        (Verdict::Absent, Some("absent")),
        (Verdict::Mismatch, Some("mismatch")),
        (Verdict::WrongTarget, Some("mismatch")),
        (Verdict::Expired, Some("expired")),
        (Verdict::Unavailable, Some("unavailable")),
        (Verdict::Consumed, None),
    ];
    let allowed = [
        "verified",
        "absent",
        "mismatch",
        "unavailable",
        "expired",
        "superseded",
    ];
    for (made, outcome) in outcomes {
        assert_eq!(made.outcome(), outcome, "{made:?}");
        assert!(outcome.is_none_or(|one| allowed.contains(&one)));
        assert!(audit_shaped(made.reason()), "{made:?}");
    }
}

/// A read that proves nothing leaves the challenge open until its last one:
/// a DNS record takes time to be seen, and a resolver may be out for a moment.
#[test]
fn a_challenge_ends_by_a_proof_its_expiry_or_its_last_read() {
    for ending in [Verdict::Verified, Verdict::Expired, Verdict::WrongTarget] {
        assert!(ending.ends(1), "{ending:?}");
    }
    for open in [Verdict::Absent, Verdict::Mismatch, Verdict::Unavailable] {
        assert!(!open.ends(1), "{open:?}");
        assert!(!open.ends(MAX_CHALLENGE_READS - 1), "{open:?}");
        assert!(open.ends(MAX_CHALLENGE_READS), "{open:?}");
    }
    assert!(
        !Verdict::Consumed.ends(MAX_CHALLENGE_READS),
        "it ended before"
    );
}

const BASE_TERMS: Terms<'static> = Terms {
    classes: &[Class::TlsCertificate],
    interval_seconds: 3600,
    daily_budget: 1,
    lifetime_seconds: 86_400,
};

#[test]
fn policy_terms_are_bounded() {
    assert!(terms_hold(&BASE_TERMS));
    let all = [
        Class::TlsCertificate,
        Class::DnsEmailPolicy,
        Class::SecurityHeaders,
    ];
    let held = [
        Terms {
            interval_seconds: MAX_INTERVAL_SECONDS,
            ..BASE_TERMS
        },
        Terms {
            daily_budget: MAX_DAILY_BUDGET,
            ..BASE_TERMS
        },
        Terms {
            lifetime_seconds: MAX_POLICY_SECONDS,
            ..BASE_TERMS
        },
        Terms {
            classes: &all,
            ..BASE_TERMS
        },
    ];
    for terms in held {
        assert!(terms_hold(&terms), "{terms:?}");
    }
    let twice = [Class::TlsCertificate, Class::TlsCertificate];
    let refused = [
        Terms {
            interval_seconds: MIN_INTERVAL_SECONDS - 1,
            ..BASE_TERMS
        },
        Terms {
            interval_seconds: MAX_INTERVAL_SECONDS + 1,
            ..BASE_TERMS
        },
        Terms {
            daily_budget: 0,
            ..BASE_TERMS
        },
        Terms {
            daily_budget: MAX_DAILY_BUDGET + 1,
            ..BASE_TERMS
        },
        Terms {
            lifetime_seconds: 0,
            ..BASE_TERMS
        },
        Terms {
            lifetime_seconds: MAX_POLICY_SECONDS + 1,
            ..BASE_TERMS
        },
        Terms {
            classes: &[],
            ..BASE_TERMS
        },
        Terms {
            classes: &twice,
            ..BASE_TERMS
        },
    ];
    for terms in refused {
        assert!(!terms_hold(&terms), "{terms:?}");
    }
    for class in all {
        assert_eq!(Class::from_text(class.as_str()), Some(class));
    }
    assert_eq!(Class::from_text("availability"), None, "no uptime class");
}

const ALLOWED: [Class; 2] = [Class::TlsCertificate, Class::SecurityHeaders];

const POLICY: LivePolicy<'static> = LivePolicy {
    classes: &ALLOWED,
    interval_seconds: 3600,
    daily_budget: 2,
    expires_at: Instant::from_micros(NOW + 1),
};

const fn admission() -> Admission<'static> {
    Admission {
        state: SiteState::Verified,
        verified_until: Some(Instant::from_micros(NOW + 1)),
        site_target: DOMAIN,
        target: DOMAIN,
        policy: Some(POLICY),
        class: Class::TlsCertificate,
        last_of_class: None,
        admitted_in_window: 0,
        now: Instant::from_micros(NOW),
    }
}

#[test]
fn admission_denies_by_default_with_its_reason() {
    assert_eq!(admit(&admission()), Ok(()));
    let expired_policy = LivePolicy {
        expires_at: Instant::from_micros(NOW),
        ..POLICY
    };
    let cases: [(Admission<'static>, Result<(), Denial>); 12] = [
        (
            Admission {
                state: SiteState::Removed,
                ..admission()
            },
            Err(Denial::Removed),
        ),
        (
            Admission {
                state: SiteState::Pending,
                ..admission()
            },
            Err(Denial::NotVerified),
        ),
        (
            Admission {
                verified_until: Some(Instant::from_micros(NOW)),
                ..admission()
            },
            Err(Denial::ProofExpired),
        ),
        (
            Admission {
                verified_until: None,
                ..admission()
            },
            Err(Denial::ProofExpired),
        ),
        (
            Admission {
                target: HOST,
                ..admission()
            },
            Err(Denial::ScopeExpansion),
        ),
        (
            Admission {
                policy: None,
                ..admission()
            },
            Err(Denial::NoPolicy),
        ),
        (
            Admission {
                policy: Some(expired_policy),
                ..admission()
            },
            Err(Denial::PolicyExpired),
        ),
        (
            Admission {
                class: Class::DnsEmailPolicy,
                ..admission()
            },
            Err(Denial::ClassNotAllowed),
        ),
        (
            Admission {
                last_of_class: Some(Instant::from_micros(NOW - HOUR + 1_000_000)),
                ..admission()
            },
            Err(Denial::TooSoon),
        ),
        (
            Admission {
                last_of_class: Some(Instant::from_micros(NOW - HOUR)),
                ..admission()
            },
            Ok(()),
        ),
        (
            Admission {
                admitted_in_window: 2,
                ..admission()
            },
            Err(Denial::BudgetSpent),
        ),
        (
            Admission {
                admitted_in_window: 1,
                ..admission()
            },
            Ok(()),
        ),
    ];
    for (facts, expected) in cases {
        assert_eq!(admit(&facts), expected, "{facts:?}");
    }
    let everything_wrong = Admission {
        state: SiteState::Removed,
        verified_until: None,
        target: HOST,
        policy: None,
        admitted_in_window: 9,
        ..admission()
    };
    assert_eq!(
        admit(&everything_wrong),
        Err(Denial::Removed),
        "a removed site is said first"
    );
    let reasons: Vec<&str> = cases
        .iter()
        .filter_map(|(_, result)| result.err())
        .map(Denial::reason)
        .collect();
    assert!(
        reasons.iter().all(|reason| audit_shaped(reason)),
        "{reasons:?}"
    );
}

#[test]
fn a_result_is_current_only_under_its_epoch() {
    assert!(still_current(SiteState::Verified, 3, 3, false));
    assert!(
        !still_current(SiteState::Verified, 4, 3, false),
        "the epoch moved"
    );
    assert!(
        !still_current(SiteState::Removed, 3, 3, false),
        "the site is gone"
    );
    assert!(
        !still_current(SiteState::Verified, 3, 3, true),
        "the policy is revoked"
    );
    let refusal = TargetRefusal::Port;
    assert_eq!(Refusal::Target(refusal).reason(), refusal.reason());
    assert_eq!(
        Refusal::Denied(Denial::TooSoon).reason(),
        Denial::TooSoon.reason()
    );
}
