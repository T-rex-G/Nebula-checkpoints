//! What a site's latest passive observations show (mission §6, ADR-118).
//!
//! A finding is derived when a site is read, from the latest recorded
//! observation of each class, and is never stored: the observation is the
//! fact, and a finding is what it shows at the instant the caller gives.
//! [`findings`] reads nothing, no clock included; the store hands it the
//! site's target, the observations it shows the owner and the database's
//! `now()`.
//!
//! A result is read in the shape the plane's probe keeps it (a bounded object
//! of allow-listed facts). A fact that is absent or not in that shape shows
//! nothing: a finding says what was seen, never what was not read.

pub use nv_authority::clock::rfc3339_micros;
use nv_authority::session::Instant;
use nv_authority::site::Class;
use serde::Serialize;
use serde_json::Value;

use crate::sites::ObservationView;

/// The longest evidence a finding carries, in bytes, cut at a character's edge.
pub const MAX_EVIDENCE_BYTES: usize = 200;

/// The least HSTS `max-age` that is not short: 180 days, in seconds.
pub const MIN_HSTS_SECONDS: u64 = 15_552_000;

/// A certificate this close to its `notAfter`, or closer, is expiring
/// (medium): 14 days, in microseconds.
pub const EXPIRING_MICROS: i64 = 1_209_600_000_000;

/// A certificate this close to its `notAfter`, or closer, is expiring soon
/// (low): 30 days, in microseconds.
pub const EXPIRING_SOON_MICROS: i64 = 2_592_000_000_000;

/// Which version of the rules below judged an observation. It moves with any
/// change of what a rule shows, so a finding says which rules it came from.
pub const RULES_VERSION: u32 = 2;

/// How much a finding matters. Ordered high first.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    High,
    Medium,
    Low,
}

/// One thing an observation shows.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SiteFinding {
    /// The same finding from one read of its site to the next: the class and
    /// the rule, or, for a certificate's end, that certificate's end, so one
    /// certificate nearing it stays one finding and its replacement is
    /// another. How much it matters changes under one id, so a decision about
    /// a finding names its rule as well.
    pub finding_id: String,
    /// The observation that shows it.
    pub observation_id: String,
    /// [`RULES_VERSION`].
    pub rules_version: u32,
    /// A stable `snake_case` name.
    pub rule: &'static str,
    /// The class of the observation that shows it.
    pub class: &'static str,
    pub severity: Severity,
    /// What was seen, at most [`MAX_EVIDENCE_BYTES`].
    pub evidence: String,
    /// When that observation was made.
    pub observed_at: String,
}

/// A check that was read and could not all be judged: finding nothing in it is
/// not a clean result, and the owner is told why.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Unjudged {
    /// The class of the observation.
    pub class: &'static str,
    /// `home_page_status` (it did not answer 2xx, so its headers are not the
    /// page's), `certificate_start`, `certificate_end` or `certificate_names`
    /// (absent or not readable), or `fact_cut` (sent, but longer than what is
    /// kept or not readable as text, and what a rule looks for is not in the
    /// part kept).
    pub reason: &'static str,
}

type Shown = (&'static str, Severity, String);

/// The findings `observations` of the site `target` show at `now`: high
/// first, then by rule. An observation of a class this does not know shows
/// nothing.
#[must_use]
pub fn findings(target: &str, observations: &[ObservationView], now: Instant) -> Vec<SiteFinding> {
    let mut found: Vec<SiteFinding> = observations
        .iter()
        .flat_map(|observation| {
            let Some(class) = Class::from_text(&observation.class) else {
                return Vec::new();
            };
            let shown = match class {
                Class::TlsCertificate => certificate(target, &observation.result, now),
                Class::SecurityHeaders => headers(&observation.result),
                Class::DnsEmailPolicy => email_policy(&observation.result),
            };
            shown
                .into_iter()
                .map(|(rule, severity, evidence)| SiteFinding {
                    finding_id: finding_id(class, rule, &observation.result),
                    observation_id: observation.observation_id.clone(),
                    rules_version: RULES_VERSION,
                    rule,
                    class: class.as_str(),
                    severity,
                    evidence: clip(&evidence),
                    observed_at: observation.observed_at.clone(),
                })
                .collect::<Vec<_>>()
        })
        .collect();
    found.sort_by(|a, b| (a.severity, a.rule).cmp(&(b.severity, b.rule)));
    found
}

/// A finding's id within its site ([`SiteFinding::finding_id`]).
fn finding_id(class: Class, rule: &str, result: &Value) -> String {
    let class = class.as_str();
    match rule {
        "certificate_expired" | "certificate_expiring" | "certificate_expiring_soon" => {
            let end = not_after(result).map_or("", |(text, _)| text);
            format!("{class}/certificate_end/{end}")
        }
        _ => format!("{class}/{rule}"),
    }
}

/// What of `observations` no rule could judge, by class and then reason.
#[must_use]
pub fn unjudged(observations: &[ObservationView]) -> Vec<Unjudged> {
    let mut found: Vec<Unjudged> = observations
        .iter()
        .flat_map(|observation| {
            let result = &observation.result;
            let Some(class) = Class::from_text(&observation.class) else {
                return Vec::new();
            };
            let reasons = match class {
                Class::TlsCertificate => vec![
                    (
                        instant_of(result, "notBefore").is_none(),
                        "certificate_start",
                    ),
                    (not_after(result).is_none(), "certificate_end"),
                    (
                        !result.get("names").is_some_and(Value::is_array),
                        "certificate_names",
                    ),
                ],
                Class::SecurityHeaders => vec![
                    (page_headers(result).is_none(), "home_page_status"),
                    (
                        page_headers(result).is_some_and(|headers| {
                            is_cut(result, HSTS)
                                || framing_unknown(result)
                                || [CSP, NOSNIFF].iter().any(|name| {
                                    is_cut(result, name) && !headers.contains_key(*name)
                                })
                        }),
                        "fact_cut",
                    ),
                ],
                Class::DnsEmailPolicy => {
                    vec![(is_cut(result, "spf") || is_cut(result, "dmarc"), "fact_cut")]
                }
            };
            reasons
                .into_iter()
                .filter(|(holds, _)| *holds)
                .map(|(_, reason)| Unjudged {
                    class: class.as_str(),
                    reason,
                })
                .collect::<Vec<_>>()
        })
        .collect();
    found.sort_by(|a, b| (a.class, a.reason).cmp(&(b.class, b.reason)));
    found
}

/// Whether the probe kept only the start of the fact `name`, or nothing of it
/// though it was sent (`cut` names it).
fn is_cut(result: &Value, name: &str) -> bool {
    result
        .get("cut")
        .and_then(Value::as_array)
        .is_some_and(|cut| cut.iter().any(|one| one.as_str() == Some(name)))
}

/// The certificate's time `name`, when it is there and reads as one.
fn instant_of<'a>(result: &'a Value, name: &str) -> Option<(&'a str, i64)> {
    let text = result.get(name)?.as_str()?;
    Some((text, rfc3339_micros(text)?))
}

/// The certificate's end, when it is there and reads as a time.
fn not_after(result: &Value) -> Option<(&str, i64)> {
    instant_of(result, "notAfter")
}

/// A certificate not valid yet from `notBefore`, expiry from `notAfter` (one
/// finding at most, the most severe), and whether `names` covers the target.
/// An unparseable or absent time, or absent `names`, shows nothing of its
/// own. The probe keeps a name that covers the target before any other, so a
/// list it cut still answers for the target.
fn certificate(target: &str, result: &Value, now: Instant) -> Vec<Shown> {
    let mut found = Vec::new();
    if let Some((text, not_before)) = instant_of(result, "notBefore")
        && not_before > now.micros()
    {
        found.push((
            "certificate_not_yet_valid",
            Severity::High,
            format!("notBefore {text}"),
        ));
    }
    if let Some((text, not_after)) = not_after(result) {
        let left = not_after.saturating_sub(now.micros());
        let expiry = if left <= 0 {
            Some(("certificate_expired", Severity::High))
        } else if left <= EXPIRING_MICROS {
            Some(("certificate_expiring", Severity::Medium))
        } else if left <= EXPIRING_SOON_MICROS {
            Some(("certificate_expiring_soon", Severity::Low))
        } else {
            None
        };
        if let Some((rule, severity)) = expiry {
            found.push((rule, severity, format!("notAfter {text}")));
        }
    }
    if let Some(names) = result.get("names").and_then(Value::as_array) {
        let names: Vec<&str> = names.iter().filter_map(Value::as_str).collect();
        if !names.iter().any(|name| covers(name, target)) {
            found.push((
                "certificate_name_mismatch",
                Severity::High,
                format!("{target} is not among: {}", names.join(", ")),
            ));
        }
    }
    found
}

/// Whether a certificate's `name` covers `target`, ASCII case ignored: the
/// same name, or `*.parent` for a target exactly one label below `parent`.
#[must_use]
pub fn covers(name: &str, target: &str) -> bool {
    match name.strip_prefix("*.") {
        Some(parent) => target
            .split_once('.')
            .is_some_and(|(_, rest)| rest.eq_ignore_ascii_case(parent)),
        None => name.eq_ignore_ascii_case(target),
    }
}

const HSTS: &str = "strict-transport-security";
const CSP: &str = "content-security-policy";
const NOSNIFF: &str = "x-content-type-options";
const FRAME_OPTIONS: &str = "x-frame-options";

/// The landing page's kept headers, when it answered 2xx: another answer's
/// headers are not the page's.
fn page_headers(result: &Value) -> Option<&serde_json::Map<String, Value>> {
    let status = result.get("status")?.as_u64()?;
    let headers = result.get("headers")?.as_object()?;
    (200..300).contains(&status).then_some(headers)
}

/// What limits who may frame the page: a `frame-ancestors` directive in any
/// policy sent (a comma parts two), or an `X-Frame-Options` browsers know.
fn framing_limited(headers: &serde_json::Map<String, Value>) -> bool {
    let header = |name: &str| headers.get(name).and_then(Value::as_str);
    let ancestors = header(CSP).is_some_and(|sent| {
        sent.split(',').any(|policy| {
            directive(policy, "frame-ancestors", |c| c.is_ascii_whitespace()).is_some()
        })
    });
    ancestors
        || header(FRAME_OPTIONS).is_some_and(|value| {
            ["DENY", "SAMEORIGIN"]
                .iter()
                .any(|known| value.trim().eq_ignore_ascii_case(known))
        })
}

/// Whether nothing kept limits framing, while a part that was not kept may.
fn framing_unknown(result: &Value) -> bool {
    (is_cut(result, CSP) || is_cut(result, FRAME_OPTIONS))
        && page_headers(result).is_some_and(|headers| !framing_limited(headers))
}

/// The landing page's security headers, read only when it answered 2xx.
fn headers(result: &Value) -> Vec<Shown> {
    let Some(headers) = page_headers(result) else {
        return Vec::new();
    };
    let header = |name: &str| headers.get(name).and_then(Value::as_str);
    let mut found = Vec::new();
    match header(HSTS) {
        _ if is_cut(result, HSTS) => {}
        None => found.push((
            "hsts_missing",
            Severity::Medium,
            "no strict-transport-security header".to_owned(),
        )),
        Some(value) if hsts_max_age(value).is_none_or(|age| age < MIN_HSTS_SECONDS) => {
            found.push((
                "hsts_short",
                Severity::Low,
                format!("strict-transport-security: {value}"),
            ));
        }
        Some(_) => {}
    }
    if header(CSP).is_none() && !is_cut(result, CSP) {
        found.push((
            "csp_missing",
            Severity::Low,
            "no content-security-policy header".to_owned(),
        ));
    }
    match header(NOSNIFF) {
        Some(value) if value.trim().eq_ignore_ascii_case("nosniff") => {}
        None if is_cut(result, NOSNIFF) => {}
        Some(value) => found.push((
            "nosniff_missing",
            Severity::Low,
            format!("x-content-type-options: {value}"),
        )),
        None => found.push((
            "nosniff_missing",
            Severity::Low,
            "no x-content-type-options header".to_owned(),
        )),
    }
    if !framing_limited(headers) && !framing_unknown(result) {
        found.push((
            "framing_unrestricted",
            Severity::Low,
            header(FRAME_OPTIONS).map_or_else(
                || "no x-frame-options header and no frame-ancestors directive".to_owned(),
                |value| format!("x-frame-options: {value}, and no frame-ancestors directive"),
            ),
        ));
    }
    found
}

/// HSTS's `max-age`, quoted or not: `None` when absent or not a number.
fn hsts_max_age(value: &str) -> Option<u64> {
    let age = directive(value, "max-age", |c| c == '=')?;
    let age = age
        .strip_prefix('"')
        .and_then(|quoted| quoted.strip_suffix('"'))
        .unwrap_or(age);
    if age.is_empty() || !age.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    age.parse().ok()
}

/// The trimmed value of the first `;`-separated directive of `text` named
/// `name` (ASCII case ignored), its name ending at `separator`.
fn directive<'a>(text: &'a str, name: &str, separator: fn(char) -> bool) -> Option<&'a str> {
    text.split(';').find_map(|part| {
        let part = part.trim();
        let (key, value) = part.split_once(separator).unwrap_or((part, ""));
        key.trim().eq_ignore_ascii_case(name).then(|| value.trim())
    })
}

/// The domain's SPF and DMARC records, each list read only when it is one.
fn email_policy(result: &Value) -> Vec<Shown> {
    let records = |key: &str| -> Option<Vec<&str>> {
        Some(
            result
                .get(key)?
                .as_array()?
                .iter()
                .filter_map(Value::as_str)
                .collect(),
        )
    };
    let mut found = Vec::new();
    if let Some(spf) = records("spf") {
        match spf.len() {
            0 => found.push(("spf_missing", Severity::Medium, "no SPF record".to_owned())),
            1 => {}
            more => found.push((
                "spf_multiple",
                Severity::Medium,
                format!("{more} SPF records"),
            )),
        }
        if let Some(record) = spf.iter().find(|record| spf_permissive(record)) {
            found.push(("spf_permissive", Severity::High, (*record).to_owned()));
        }
    }
    if let Some(dmarc) = records("dmarc") {
        match dmarc.len() {
            0 => found.push((
                "dmarc_missing",
                Severity::Medium,
                "no DMARC record".to_owned(),
            )),
            1 => {}
            // RFC 7489 §6.6.3: receivers that find more than one apply none.
            more => found.push((
                "dmarc_multiple",
                Severity::Medium,
                format!("{more} DMARC records"),
            )),
        }
        let monitor_only = |record: &&&str| {
            directive(record, "p", |c| c == '=').is_some_and(|p| p.eq_ignore_ascii_case("none"))
        };
        if let Some(record) = dmarc.iter().find(monitor_only) {
            found.push(("dmarc_monitor_only", Severity::Low, (*record).to_owned()));
        }
    }
    found
}

/// Whether an SPF record passes every sender: an `all` term qualified `+`
/// or not qualified at all (RFC 7208 §5.1: nothing after `all` is tested,
/// so a bare `all` anywhere passes everything).
fn spf_permissive(record: &str) -> bool {
    record
        .split_ascii_whitespace()
        .any(|term| term.eq_ignore_ascii_case("+all") || term.eq_ignore_ascii_case("all"))
}

/// At most [`MAX_EVIDENCE_BYTES`] of `text`, cut at a character's edge.
fn clip(text: &str) -> String {
    text.char_indices()
        .take_while(|(at, c)| at.saturating_add(c.len_utf8()) <= MAX_EVIDENCE_BYTES)
        .map(|(_, c)| c)
        .collect()
}
