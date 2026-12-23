//! Sites (NX-6 continuation, mission §6, migration 048): a domain or a host a
//! workspace registers with no provider, the proof that it controls one, and
//! the passive monitoring its owner authorises.
//!
//! Like the rest of the crate it decides over facts handed in and reads
//! nothing: no resolver, no socket, no clock. The control plane reads DNS or
//! fetches the well-known file through its own bounded verification
//! capability and hands in what it saw; the store reads the challenge, the
//! site and its policy in the transaction that acts on them.
//!
//! - [`canonical`] gives the one name a site may have: lowercase LDH ASCII,
//!   two labels or more, nothing a URL or an address could add. A domain site
//!   covers that name and nothing else: no subdomain, redirect target, CDN,
//!   address or other host.
//! - [`fits`] says which method can prove which kind: a DNS TXT record proves
//!   a domain or a host, an HTTPS well-known file a host only.
//! - [`instructions`] and [`verdict`] are the two halves of a challenge: what
//!   the owner publishes, and whether what was read back proves it. Only the
//!   token's SHA-256 is kept; the token itself goes back to the owner once.
//!   An answer that could not be read is [`Verdict::Unavailable`], never a
//!   proof.
//! - [`terms_hold`] bounds a monitoring policy, and [`admit`] decides each
//!   observation under it: a verified site whose proof is fresh, a live
//!   policy that allows the class, the least interval kept and the daily
//!   budget not spent. Control is not permission for active testing: the
//!   classes are passive observations only.
//! - [`still_current`] says whether what an admitted observation brought back
//!   may still be kept, [`current`] whether what was kept is what the site
//!   shows now or history, and why, and [`next_due`] when time alone admits
//!   the next one.
//!
//! - [`renewal_due`] and [`still_published`] keep a proof fresh for a site read
//!   on a schedule: its own challenge, still where it was, and never for longer
//!   than [`MAX_PROOF_LIFE_MICROS`]. A name whose new holder takes the record
//!   away stops being read within a week, whoever proved it before.
//!
//! The bounds on how often names are read are this module's too
//! ([`MAX_CHALLENGE_READS`] and what follows it); the store counts. A policy's
//! budget and [`MAX_DAILY_OBSERVATIONS`] count observations. The bounds of a
//! name's hour and a deployment's day count reads, a DNS question or an HTTPS
//! or TLS exchange each ([`Class::reads`]), and not packets. A read is counted
//! when it is admitted, whatever becomes of it, and is admitted only if all it
//! costs still fits.

use sha2::{Digest, Sha256};

use crate::asset::{AssetKind, BasisKind, ProofMethod, max_proof_age_micros, method_fits};
use crate::session::{Instant, hex_digit, is_base64url};

const HOUR_MICROS: i64 = 3_600_000_000;

/// How long a challenge stays open (048 allows at most 72 hours).
pub const CHALLENGE_LIFETIME_MICROS: i64 = 72 * HOUR_MICROS;

/// The window a policy's daily budget is counted over.
pub const BUDGET_WINDOW_MICROS: i64 = 24 * HOUR_MICROS;

/// The longest name a site may have, in bytes.
pub const MAX_TARGET_BYTES: usize = 253;

/// The longest label of a name, in bytes.
pub const MAX_LABEL_BYTES: usize = 63;

/// The label a DNS challenge is published under, before the site's name.
pub const CHALLENGE_LABEL: &str = "_nebulavisory-challenge";

/// The path an HTTPS challenge is served under, before the challenge's id.
pub const WELL_KNOWN_PATH: &str = "/.well-known/nebulavisory-verification/";

/// The headers a security-header observation keeps; no other.
pub const SECURITY_HEADERS: [&str; 6] = [
    "strict-transport-security",
    "content-security-policy",
    "x-content-type-options",
    "x-frame-options",
    "referrer-policy",
    "permissions-policy",
];

/// The least interval between two observations of one class, in seconds.
pub const MIN_INTERVAL_SECONDS: u32 = 3_600;

/// The greatest interval a policy may name, in seconds (a week).
pub const MAX_INTERVAL_SECONDS: u32 = 604_800;

/// The most observations a policy admits in a day.
pub const MAX_DAILY_BUDGET: u32 = 24;

/// The longest a policy may stand, in seconds (90 days).
pub const MAX_POLICY_SECONDS: u32 = 7_776_000;

/// The most live sites a workspace may have.
pub const MAX_LIVE_SITES: i64 = 100;

/// The most times one challenge is read before it is used up (048's CHECK).
pub const MAX_CHALLENGE_READS: i32 = 20;

/// The most times one name is read for a proof in a day, for one workspace:
/// three challenges read to their end. Neither a new challenge nor the same
/// name registered again adds to it.
pub const MAX_DAILY_READS_OF_NAME: i64 = 60;

/// The most times a workspace's names are read for a proof in a day.
pub const MAX_DAILY_READS: i64 = 300;

/// The most reads of sites, for a proof or under a policy, one workspace has
/// under way at once: one for each [`Class`]. A look for a proof to go on
/// waits while there are so many, and is not counted for the others.
pub const MAX_READS_UNDER_WAY: i64 = 3;

/// The most registrations, challenges and policies a workspace records in a
/// day. Each leaves a row, whether or not a removal follows.
pub const MAX_DAILY_CHANGES: i64 = 300;

/// The most observations of a workspace's sites in a day, all its policies
/// together: a hundred sites, each of their three classes once.
pub const MAX_DAILY_OBSERVATIONS: i64 = 300;

/// The most times one name is read in an hour for one [`Reading`], by every
/// workspace that names it: one a minute. Anyone may register a name, so
/// without it many workspaces could together be a load on a site that is none
/// of theirs.
pub const MAX_HOURLY_READS_OF_ANY_NAME: i64 = 60;

/// The most reads of sites a deployment makes in a day, for everyone; an
/// operator's approval may say fewer. See [`Reading::share_of`].
pub const MAX_DAILY_READS_OF_ALL: i64 = 10_000;

/// How many looks for a proof one site can have in a day.
pub const MAX_DAILY_RENEWAL_LOOKS: i64 = 4;

/// Why a site is read. The two are counted apart: anyone may try to prove a
/// name, and only who proved it has it monitored, so nobody who proved nothing
/// can use up the reads of who did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reading {
    /// For a proof its owner asks for.
    Proof,
    /// Under a policy, or for a proof to go on: of a name proven already.
    Monitoring,
}

impl Reading {
    /// How many of a deployment's `total` reads in a day are for this: three
    /// in ten for proofs, at least one, and the rest for monitoring.
    #[must_use]
    pub fn share_of(self, total: i64) -> i64 {
        let proofs = total.saturating_mul(3).saturating_add(9);
        let proofs = proofs.checked_div(10).unwrap_or(0);
        match self {
            Self::Proof => proofs,
            Self::Monitoring => total.saturating_sub(proofs),
        }
    }
}

/// How long before a proof ends monitoring on a schedule looks for it again.
pub const RENEWAL_WINDOW_MICROS: i64 = 48 * HOUR_MICROS;

/// How long after a look that renewed nothing the next one is made.
pub const RENEWAL_RETRY_MICROS: i64 = 6 * HOUR_MICROS;

/// The longest one published challenge keeps a site proven, from when it first
/// did (055 allows no more): after that the owner answers a new one.
pub const MAX_PROOF_LIFE_MICROS: i64 = 90 * 24 * HOUR_MICROS;

/// Top-level names that never reach a customer's public site: this machine's
/// own, a private network's by habit or by default, and the ones another
/// resolver than the public DNS answers.
const RESERVED: [&str; 11] = [
    "localhost",
    "localdomain",
    "local",
    "internal",
    "intranet",
    "lan",
    "home",
    "corp",
    "onion",
    "alt",
    "arpa",
];

/// Top-level names reserved for testing (RFC 2606): a local lab's only.
const LAB_ONLY: [&str; 3] = ["test", "example", "invalid"];

/// Which names a deployment accepts: server-held configuration, never a
/// value a request carries.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Policy {
    /// A customer's public names only.
    Customer,
    /// A local lab: the testing names (`.test`, `.example`, `.invalid`) as well.
    LocalLab,
}

/// Why a name is not a site's canonical name.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TargetRefusal {
    Empty,
    /// Longer than [`MAX_TARGET_BYTES`].
    TooLong,
    /// A `user@` part.
    Userinfo,
    /// A path, query, fragment or scheme (`/`, `\`, `?`, `#`).
    Path,
    /// An IPv4 or IPv6 address, bracketed or not, with or without a port.
    IpLiteral,
    Port,
    Wildcard,
    TrailingDot,
    /// A character outside lowercase letters, digits, `-` and `.` (after
    /// uppercase ASCII is lowered): an underscore, a space, a U-label.
    Character,
    /// An empty label, or one longer than [`MAX_LABEL_BYTES`].
    LabelLength,
    /// A label that starts or ends with `-`.
    Hyphen,
    /// Fewer than two labels.
    SingleLabel,
    /// A top-level label shorter than two characters, or neither letters alone
    /// nor an A-label (`xn--`). A name that ends in a number is an IPv4 address
    /// to a URL parser or a resolver, in hex and octal too (`127.0.0.0x1`).
    TopLevel,
    /// Under a top-level name that never reaches a public site: `.localhost`,
    /// `.local`, `.internal`, `.lan`, `.onion`, `.arpa` and their like.
    Reserved,
    /// Under `.test`, `.example` or `.invalid` where the policy is not a lab's.
    LabOnly,
}

impl TargetRefusal {
    /// The reason as the store and the audit record it.
    #[must_use]
    pub const fn reason(self) -> &'static str {
        match self {
            Self::Empty => "target_empty",
            Self::TooLong => "target_too_long",
            Self::Userinfo => "target_userinfo",
            Self::Path => "target_path",
            Self::IpLiteral => "target_ip_literal",
            Self::Port => "target_port",
            Self::Wildcard => "target_wildcard",
            Self::TrailingDot => "target_trailing_dot",
            Self::Character => "target_character",
            Self::LabelLength => "target_label_length",
            Self::Hyphen => "target_hyphen",
            Self::SingleLabel => "target_single_label",
            Self::TopLevel => "target_top_level",
            Self::Reserved => "target_reserved",
            Self::LabOnly => "target_lab_only",
        }
    }
}

const fn is_ldh(byte: u8) -> bool {
    byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-'
}

/// The canonical name `input` stands for, or why it has none. Uppercase ASCII
/// is lowered; nothing else is changed, trimmed or decoded (an
/// internationalised name is given as its A-labels).
///
/// # Errors
///
/// The first [`TargetRefusal`] the name meets.
pub fn canonical(input: &str, policy: Policy) -> Result<String, TargetRefusal> {
    use std::net::{IpAddr, SocketAddr};
    if input.is_empty() {
        return Err(TargetRefusal::Empty);
    }
    if input.len() > MAX_TARGET_BYTES {
        return Err(TargetRefusal::TooLong);
    }
    if input.contains('@') {
        return Err(TargetRefusal::Userinfo);
    }
    if input.contains(['/', '\\', '?', '#']) {
        return Err(TargetRefusal::Path);
    }
    if input.starts_with('[')
        || input.parse::<IpAddr>().is_ok()
        || input.parse::<SocketAddr>().is_ok()
    {
        return Err(TargetRefusal::IpLiteral);
    }
    if input.contains(':') {
        return Err(TargetRefusal::Port);
    }
    if input.contains('*') {
        return Err(TargetRefusal::Wildcard);
    }
    if input.ends_with('.') {
        return Err(TargetRefusal::TrailingDot);
    }
    let name = input.to_ascii_lowercase();
    for label in name.split('.') {
        if !label.bytes().all(is_ldh) {
            return Err(TargetRefusal::Character);
        }
        if label.is_empty() || label.len() > MAX_LABEL_BYTES {
            return Err(TargetRefusal::LabelLength);
        }
        if label.starts_with('-') || label.ends_with('-') {
            return Err(TargetRefusal::Hyphen);
        }
    }
    let (rest, top) = name.rsplit_once('.').unwrap_or(("", name.as_str()));
    if RESERVED.contains(&top) {
        return Err(TargetRefusal::Reserved);
    }
    if policy == Policy::Customer && LAB_ONLY.contains(&top) {
        return Err(TargetRefusal::LabOnly);
    }
    if rest.is_empty() {
        return Err(TargetRefusal::SingleLabel);
    }
    let named = top.starts_with("xn--") || top.bytes().all(|byte| byte.is_ascii_lowercase());
    if top.len() < 2 || !named {
        return Err(TargetRefusal::TopLevel);
    }
    Ok(name)
}

/// What kind of site it is. A domain covers its name only; a host is one
/// machine's name.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SiteKind {
    Domain,
    Host,
}

impl SiteKind {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Domain => "domain",
            Self::Host => "host",
        }
    }

    #[must_use]
    pub fn from_text(text: &str) -> Option<Self> {
        Some(match text {
            "domain" => Self::Domain,
            "host" => Self::Host,
            _ => return None,
        })
    }

    #[must_use]
    pub const fn asset_kind(self) -> AssetKind {
        match self {
            Self::Domain => AssetKind::Domain,
            Self::Host => AssetKind::Host,
        }
    }
}

/// How control of a site is proven.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Method {
    DnsTxt,
    HttpsWellKnown,
}

impl Method {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::DnsTxt => "dns_txt",
            Self::HttpsWellKnown => "https_well_known",
        }
    }

    #[must_use]
    pub fn from_text(text: &str) -> Option<Self> {
        Some(match text {
            "dns_txt" => Self::DnsTxt,
            "https_well_known" => Self::HttpsWellKnown,
            _ => return None,
        })
    }

    #[must_use]
    pub const fn proof_method(self) -> ProofMethod {
        match self {
            Self::DnsTxt => ProofMethod::DnsTxt,
            Self::HttpsWellKnown => ProofMethod::HttpsWellKnown,
        }
    }

    /// How long a proof by this method stands: the asset contract's proof age.
    #[must_use]
    pub const fn proof_lifetime_micros(self) -> i64 {
        max_proof_age_micros(self.proof_method())
    }
}

/// Whether `method` can prove control of a site of `kind`: the asset
/// contract's own rule for technical control.
#[must_use]
pub const fn fits(method: Method, kind: SiteKind) -> bool {
    method_fits(
        method.proof_method(),
        BasisKind::TechnicalControl,
        kind.asset_kind(),
    )
}

/// Whether `token` has the shape of a challenge or ticket token: 32 bytes
/// from the plane's secure random source, base64url without padding (43
/// characters), as `nv_github::codec::random_value(32)` makes them.
#[must_use]
pub fn is_token(token: &str) -> bool {
    token.len() == 43 && token.bytes().all(is_base64url)
}

/// Lowercase hex of SHA-256: what the store keeps of a token.
#[must_use]
pub fn token_digest(token: &[u8]) -> String {
    Sha256::digest(token)
        .iter()
        .fold(String::with_capacity(64), |mut text, byte| {
            text.push(hex_digit(byte >> 4));
            text.push(hex_digit(byte & 0x0f));
            text
        })
}

/// Whether two digests are equal, in time that depends on their length only.
pub(crate) fn same_digest(left: &str, right: &str) -> bool {
    left.len() == right.len()
        && left
            .bytes()
            .zip(right.bytes())
            .fold(0u8, |differs, (a, b)| differs | (a ^ b))
            == 0
}

/// Where a challenge is read back: the DNS name its TXT record is published
/// under, or the HTTPS URL its file is served at. Nothing read anywhere else
/// proves it.
#[must_use]
pub fn location(method: Method, target: &str, challenge_id: &str) -> String {
    match method {
        Method::DnsTxt => format!("{CHALLENGE_LABEL}.{target}"),
        Method::HttpsWellKnown => format!("https://{target}{WELL_KNOWN_PATH}{challenge_id}"),
    }
}

/// The TXT value of a challenge: `nv1=<challenge id>.<token>`.
fn txt_value(challenge_id: &str, token: &str) -> String {
    format!("nv1={challenge_id}.{token}")
}

/// What the owner publishes to answer a challenge. It carries the token: it
/// is given to the owner once and kept nowhere, and its `Debug` says where it
/// is published, never what.
#[derive(Clone, PartialEq, Eq)]
pub enum Instructions {
    /// A TXT record `value` under the name `name`.
    DnsTxt { name: String, value: String },
    /// A file at `url` whose body is exactly `body`, served over HTTPS.
    HttpsWellKnown { url: String, body: String },
}

impl std::fmt::Debug for Instructions {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let (method, at) = match self {
            Self::DnsTxt { name, .. } => ("DnsTxt", name),
            Self::HttpsWellKnown { url, .. } => ("HttpsWellKnown", url),
        };
        f.debug_struct(method)
            .field("at", at)
            .finish_non_exhaustive()
    }
}

/// The instructions for a challenge issued with `token`.
#[must_use]
pub fn instructions(method: Method, target: &str, challenge_id: &str, token: &str) -> Instructions {
    let at = location(method, target, challenge_id);
    match method {
        Method::DnsTxt => Instructions::DnsTxt {
            name: at,
            value: txt_value(challenge_id, token),
        },
        Method::HttpsWellKnown => Instructions::HttpsWellKnown {
            url: at,
            body: token.to_owned(),
        },
    }
}

/// A challenge as the store holds it: never its token.
#[derive(Debug, Clone, Copy)]
pub struct Challenge<'a> {
    pub challenge_id: &'a str,
    /// The exact target it was issued for.
    pub target: &'a str,
    pub method: Method,
    pub token_digest: &'a str,
    pub expires_at: Instant,
    /// Used by a verification already, or replaced by a later challenge.
    pub consumed: bool,
}

/// What the verification capability read. What it found may be a live token:
/// its `Debug` counts the values and shows none.
#[derive(Clone, PartialEq, Eq)]
pub enum Answer {
    /// Nothing could be read: a timeout, a refused address, a resolver or TLS
    /// failure, a redirect, a body over the bound.
    Unavailable,
    /// The name has no TXT record, or the file is not there.
    Absent,
    /// The TXT strings at the name (each one record's strings joined), or the
    /// file's body.
    Found(Vec<Vec<u8>>),
}

impl std::fmt::Debug for Answer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Unavailable => f.write_str("Unavailable"),
            Self::Absent => f.write_str("Absent"),
            Self::Found(values) => write!(f, "Found({} values)", values.len()),
        }
    }
}

/// What was read, where, and by which method.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Evidence {
    pub method: Method,
    /// The DNS name queried or the URL fetched, exactly.
    pub location: String,
    pub answer: Answer,
}

/// What a challenge's evidence shows.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    /// The token was found where the challenge put it: control is proven.
    Verified,
    Absent,
    /// Something was found there, but not this challenge's token.
    Mismatch,
    Expired,
    /// The challenge was used already, or replaced.
    Consumed,
    /// The challenge or the evidence is for another target, place or method
    /// than the site's.
    WrongTarget,
    /// Nothing could be read. It proves nothing, either way.
    Unavailable,
}

impl Verdict {
    /// The reason as the audit records it.
    #[must_use]
    pub const fn reason(self) -> &'static str {
        match self {
            Self::Verified => "site_verified",
            Self::Absent => "site_verification_absent",
            Self::Mismatch => "site_verification_mismatch",
            Self::Expired => "site_verification_expired",
            Self::Consumed => "site_verification_consumed",
            Self::WrongTarget => "site_verification_wrong_target",
            Self::Unavailable => "site_verification_unavailable",
        }
    }

    /// Whether the challenge ends with this verdict, its `reads`-th read. A
    /// proof, an expiry and another target's evidence end it at once. A read
    /// that found nothing, something else, or could not be made decides
    /// nothing: a record takes time to be seen, so the challenge stays open
    /// for another read, [`MAX_CHALLENGE_READS`] in all.
    #[must_use]
    pub const fn ends(self, reads: i32) -> bool {
        match self {
            Self::Verified | Self::Expired | Self::WrongTarget => true,
            Self::Absent | Self::Mismatch | Self::Unavailable => reads >= MAX_CHALLENGE_READS,
            Self::Consumed => false,
        }
    }

    /// The outcome a challenge that ends with this verdict is consumed with
    /// (048), or `None` when it was consumed already and nothing changes.
    #[must_use]
    pub const fn outcome(self) -> Option<&'static str> {
        match self {
            Self::Verified => Some("verified"),
            Self::Absent => Some("absent"),
            Self::Mismatch | Self::WrongTarget => Some("mismatch"),
            Self::Expired => Some("expired"),
            Self::Unavailable => Some("unavailable"),
            Self::Consumed => None,
        }
    }
}

/// Whether `value` carries the challenge's token, compared by digest in
/// constant time.
fn proves(challenge: &Challenge<'_>, value: &[u8]) -> bool {
    let token = match challenge.method {
        Method::DnsTxt => {
            let prefix = format!("nv1={}.", challenge.challenge_id);
            value.strip_prefix(prefix.as_bytes())
        }
        Method::HttpsWellKnown => Some(value),
    };
    token.is_some_and(|token| same_digest(&token_digest(token), challenge.token_digest))
}

/// What `evidence` shows of `challenge`, for the site whose target is now
/// `site_target`, at `now`: a used, expired or misplaced challenge first,
/// then what was read. Only the token at the challenge's own location, by
/// its own method, for the site's unchanged target, is a proof.
#[must_use]
pub fn verdict(
    challenge: &Challenge<'_>,
    site_target: &str,
    evidence: &Evidence,
    now: Instant,
) -> Verdict {
    if challenge.consumed {
        return Verdict::Consumed;
    }
    if now >= challenge.expires_at {
        return Verdict::Expired;
    }
    let expected = location(challenge.method, challenge.target, challenge.challenge_id);
    if challenge.target != site_target
        || evidence.method != challenge.method
        || evidence.location != expected
    {
        return Verdict::WrongTarget;
    }
    match &evidence.answer {
        Answer::Unavailable => Verdict::Unavailable,
        Answer::Absent => Verdict::Absent,
        Answer::Found(values) if values.is_empty() => Verdict::Absent,
        Answer::Found(values) => {
            if values.iter().any(|value| proves(challenge, value)) {
                Verdict::Verified
            } else {
                Verdict::Mismatch
            }
        }
    }
}

/// Whether `evidence` shows the challenge that proved a site still published
/// where it was, so the proof may be renewed: judged exactly as the proof was,
/// save that a challenge is consumed by it and its 72 hours are over. Nothing
/// read, something else there, or another name or place renews nothing.
#[must_use]
pub fn still_published(
    challenge: &Challenge<'_>,
    site_target: &str,
    evidence: &Evidence,
    now: Instant,
) -> bool {
    let open = Challenge {
        consumed: false,
        expires_at: Instant::from_micros(i64::MAX),
        ..*challenge
    };
    verdict(&open, site_target, evidence, now) == Verdict::Verified
}

/// When a proof first made at `proven_at`, which ends at `verified_until`,
/// ends once it is renewed at `now`: the method's proof age later, and never
/// more than [`MAX_PROOF_LIFE_MICROS`] after it was first made. `None` when
/// renewing it would gain nothing.
#[must_use]
pub fn renewed_until(
    proven_at: Instant,
    verified_until: Instant,
    method: Method,
    now: Instant,
) -> Option<Instant> {
    let last = proven_at.micros().saturating_add(MAX_PROOF_LIFE_MICROS);
    let until = now.micros().saturating_add(method.proof_lifetime_micros());
    let until = Instant::from_micros(until.min(last));
    (now < until && verified_until < until).then_some(until)
}

/// Whether a proof first made at `proven_at`, which ends at `verified_until`,
/// is looked for again at `now`: it still stands, it ends within
/// [`RENEWAL_WINDOW_MICROS`] and before its challenge's
/// [`MAX_PROOF_LIFE_MICROS`] are over, and the last look was not just now.
#[must_use]
pub fn renewal_due(
    proven_at: Instant,
    verified_until: Instant,
    tried_at: Option<Instant>,
    now: Instant,
) -> bool {
    let since = |then: Instant| now.micros().saturating_sub(then.micros());
    now < verified_until
        && verified_until.micros().saturating_sub(now.micros()) <= RENEWAL_WINDOW_MICROS
        && verified_until.micros() < proven_at.micros().saturating_add(MAX_PROOF_LIFE_MICROS)
        && tried_at.is_none_or(|tried| since(tried) >= RENEWAL_RETRY_MICROS)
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

/// What a policy may observe: passive reads only.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Class {
    /// The certificate the host presents, and when it expires.
    TlsCertificate,
    /// The domain's published email policy (SPF, DMARC).
    DnsEmailPolicy,
    /// The security headers of the host's landing page.
    SecurityHeaders,
}

impl Class {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::TlsCertificate => "tls_certificate",
            Self::DnsEmailPolicy => "dns_email_policy",
            Self::SecurityHeaders => "security_headers",
        }
    }

    /// How many reads one observation is: an email policy asks for the
    /// domain's records and for `_dmarc`'s.
    #[must_use]
    pub const fn reads(self) -> i64 {
        match self {
            Self::DnsEmailPolicy => 2,
            Self::TlsCertificate | Self::SecurityHeaders => 1,
        }
    }

    #[must_use]
    pub fn from_text(text: &str) -> Option<Self> {
        Some(match text {
            "tls_certificate" => Self::TlsCertificate,
            "dns_email_policy" => Self::DnsEmailPolicy,
            "security_headers" => Self::SecurityHeaders,
            _ => return None,
        })
    }
}

/// What an owner asks a monitoring policy to allow.
#[derive(Debug, Clone, Copy)]
pub struct Terms<'a> {
    pub classes: &'a [Class],
    pub interval_seconds: u32,
    pub daily_budget: u32,
    /// How long it stands from its approval.
    pub lifetime_seconds: u32,
    /// Whether what it allows is also read on its own, each class when its
    /// interval has passed, with nobody asking. Off unless the owner says so.
    pub scheduled: bool,
}

/// Whether the terms are within what a policy may allow: at least one class,
/// none twice; an interval of an hour to a week; one to
/// [`MAX_DAILY_BUDGET`] observations a day; a life of at most 90 days.
#[must_use]
pub fn terms_hold(terms: &Terms<'_>) -> bool {
    let distinct = terms.classes.iter().enumerate().all(|(at, class)| {
        !terms
            .classes
            .iter()
            .skip(at.saturating_add(1))
            .any(|other| other == class)
    });
    !terms.classes.is_empty()
        && distinct
        && (MIN_INTERVAL_SECONDS..=MAX_INTERVAL_SECONDS).contains(&terms.interval_seconds)
        && (1..=MAX_DAILY_BUDGET).contains(&terms.daily_budget)
        && (1..=MAX_POLICY_SECONDS).contains(&terms.lifetime_seconds)
}

/// Where a site stands, as the store holds it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SiteState {
    Pending,
    Verified,
    Removed,
}

impl SiteState {
    #[must_use]
    pub fn from_text(text: &str) -> Option<Self> {
        Some(match text {
            "pending" => Self::Pending,
            "verified" => Self::Verified,
            "removed" => Self::Removed,
            _ => return None,
        })
    }
}

/// Whether a site is verified with a proof that still stands at `now`.
#[must_use]
pub fn verified_now(state: SiteState, verified_until: Option<Instant>, now: Instant) -> bool {
    state == SiteState::Verified && verified_until.is_some_and(|until| now < until)
}

/// A site's live policy, as the store holds it.
#[derive(Debug, Clone, Copy)]
pub struct LivePolicy<'a> {
    pub classes: &'a [Class],
    pub interval_seconds: u32,
    pub daily_budget: u32,
    pub expires_at: Instant,
}

/// An observation asked for, and the facts it is decided on, read in the
/// transaction that would admit it.
#[derive(Debug, Clone, Copy)]
pub struct Admission<'a> {
    pub state: SiteState,
    pub verified_until: Option<Instant>,
    /// The site's canonical target.
    pub site_target: &'a str,
    /// The target the observation would reach.
    pub target: &'a str,
    /// The site's policy that is not revoked, if any.
    pub policy: Option<LivePolicy<'a>>,
    pub class: Class,
    /// When the latest observation of this class was admitted.
    pub last_of_class: Option<Instant>,
    /// How many observations of the site were admitted in the last day.
    pub admitted_in_window: u32,
    pub now: Instant,
}

/// Why an observation is not admitted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Denial {
    Removed,
    /// Pending: control was never proven.
    NotVerified,
    /// Verified once, but the proof is past its seven days.
    ProofExpired,
    /// Another target than the site's exact canonical one.
    ScopeExpansion,
    /// No policy, or only a revoked one.
    NoPolicy,
    PolicyExpired,
    ClassNotAllowed,
    /// Within the policy's interval of the last observation of this class.
    TooSoon,
    /// The day's budget is spent.
    BudgetSpent,
}

impl Denial {
    /// The reason as the audit records it.
    #[must_use]
    pub const fn reason(self) -> &'static str {
        match self {
            Self::Removed => "site_observation_site_removed",
            Self::NotVerified => "site_observation_not_verified",
            Self::ProofExpired => "site_observation_proof_expired",
            Self::ScopeExpansion => "site_observation_scope_expansion",
            Self::NoPolicy => "site_observation_no_policy",
            Self::PolicyExpired => "site_observation_policy_expired",
            Self::ClassNotAllowed => "site_observation_class_not_allowed",
            Self::TooSoon => "site_observation_too_soon",
            Self::BudgetSpent => "site_observation_budget_spent",
        }
    }
}

/// Whether the observation may be admitted: deny by default, each fact in turn.
///
/// # Errors
///
/// The first [`Denial`] the facts meet.
pub fn admit(facts: &Admission<'_>) -> Result<(), Denial> {
    let now = facts.now;
    match facts.state {
        SiteState::Removed => return Err(Denial::Removed),
        SiteState::Pending => return Err(Denial::NotVerified),
        SiteState::Verified => {}
    }
    if !verified_now(facts.state, facts.verified_until, now) {
        return Err(Denial::ProofExpired);
    }
    if facts.target != facts.site_target {
        return Err(Denial::ScopeExpansion);
    }
    let Some(policy) = facts.policy else {
        return Err(Denial::NoPolicy);
    };
    if now >= policy.expires_at {
        return Err(Denial::PolicyExpired);
    }
    if !policy.classes.contains(&facts.class) {
        return Err(Denial::ClassNotAllowed);
    }
    let interval = i64::from(policy.interval_seconds).saturating_mul(1_000_000);
    if facts
        .last_of_class
        .is_some_and(|last| now.micros().saturating_sub(last.micros()) < interval)
    {
        return Err(Denial::TooSoon);
    }
    if facts.admitted_in_window >= policy.daily_budget {
        return Err(Denial::BudgetSpent);
    }
    Ok(())
}

/// When the observation `facts` ask for is next admitted, if nothing changes:
/// once the policy's interval since the last of its class has passed and the
/// day's budget has room again. `day` holds when each observation counted in
/// the budget was admitted, oldest first. `None` when time alone does not
/// admit it: the site, its proof or its policy refuses it, or ends first.
#[must_use]
pub fn next_due(facts: &Admission<'_>, day: &[Instant]) -> Option<Instant> {
    match admit(facts) {
        Ok(()) => return Some(facts.now),
        Err(Denial::TooSoon | Denial::BudgetSpent) => {}
        Err(_) => return None,
    }
    let (policy, until) = (facts.policy?, facts.verified_until?);
    let interval = i64::from(policy.interval_seconds).saturating_mul(1_000_000);
    let after_interval = facts
        .last_of_class
        .map(|last| last.micros().saturating_add(interval));
    // The budget has room once enough of the oldest have left the window.
    let after_budget = usize::try_from(policy.daily_budget)
        .ok()
        .and_then(|budget| day.len().checked_sub(budget))
        .and_then(|at| day.get(at))
        .map(|leaves| leaves.micros().saturating_add(BUDGET_WINDOW_MICROS));
    let due = after_interval.max(after_budget)?.max(facts.now.micros());
    (due < until.micros() && due < policy.expires_at.micros()).then(|| Instant::from_micros(due))
}

/// Whether an observation admitted under `admitted_epoch` may still be
/// recorded at `now`: the site's proof stands, its epoch has not moved, and
/// the policy it was admitted under is neither revoked nor past its end.
#[must_use]
pub fn still_current(
    state: SiteState,
    verified_until: Option<Instant>,
    site_epoch: i64,
    admitted_epoch: i64,
    policy_revoked: bool,
    policy_expires_at: Instant,
    now: Instant,
) -> bool {
    verified_now(state, verified_until, now)
        && site_epoch == admitted_epoch
        && !policy_revoked
        && now < policy_expires_at
}

/// How old a successful read may be and still be what a site shows now.
/// Longer than a policy's longest interval, so a site read as often as its
/// policy allows never ages between two reads.
pub const MAX_EVIDENCE_AGE_MICROS: i64 = 30 * 24 * 60 * 60 * 1_000_000;

/// The latest successful read of one class, and what it was made under.
#[derive(Debug, Clone, Copy)]
pub struct Evidenced {
    pub observed_at: Instant,
    /// The site's epoch when it was admitted.
    pub epoch: i64,
    /// Whether it was made under the policy that is live now.
    pub under_live_policy: bool,
}

/// Why a site's latest successful read of a class is history, not what the
/// site shows now.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NotCurrent {
    /// No read of this class has succeeded.
    NeverRead,
    /// The site is not verified, or its proof has expired.
    ProofEnded,
    /// No policy, or only a revoked one.
    NoPolicy,
    PolicyExpired,
    ClassNotAllowed,
    /// It was made under a policy that has been replaced.
    PolicyReplaced,
    /// Control was proven again since, and nothing was read under that proof.
    ProofRenewed,
    /// A later read of the class did not succeed.
    LastReadFailed,
    /// It is older than [`MAX_EVIDENCE_AGE_MICROS`].
    Aged,
}

impl NotCurrent {
    /// The reason as the site's view says it.
    #[must_use]
    pub const fn reason(self) -> &'static str {
        match self {
            Self::NeverRead => "never_read",
            Self::ProofEnded => "proof_ended",
            Self::NoPolicy => "no_policy",
            Self::PolicyExpired => "policy_expired",
            Self::ClassNotAllowed => "class_not_allowed",
            Self::PolicyReplaced => "policy_replaced",
            Self::ProofRenewed => "proof_renewed",
            Self::LastReadFailed => "last_read_failed",
            Self::Aged => "aged",
        }
    }
}

/// Whether `latest`, the latest successful read of the class `facts` name, is
/// what the site shows now: under today's proof and policy, not followed by a
/// read that failed, and not too old. `facts` are the admission's own, so the
/// two are judged on one reading of the site.
///
/// # Errors
///
/// The first [`NotCurrent`] that holds.
pub fn current(
    facts: &Admission<'_>,
    site_epoch: i64,
    latest: Option<Evidenced>,
    later_read_failed: bool,
) -> Result<(), NotCurrent> {
    let Some(latest) = latest else {
        return Err(NotCurrent::NeverRead);
    };
    if !verified_now(facts.state, facts.verified_until, facts.now) {
        return Err(NotCurrent::ProofEnded);
    }
    let Some(policy) = facts.policy else {
        return Err(NotCurrent::NoPolicy);
    };
    if facts.now >= policy.expires_at {
        return Err(NotCurrent::PolicyExpired);
    }
    if !policy.classes.contains(&facts.class) {
        return Err(NotCurrent::ClassNotAllowed);
    }
    if !latest.under_live_policy {
        return Err(NotCurrent::PolicyReplaced);
    }
    if latest.epoch != site_epoch {
        return Err(NotCurrent::ProofRenewed);
    }
    if later_read_failed {
        return Err(NotCurrent::LastReadFailed);
    }
    if facts
        .now
        .micros()
        .saturating_sub(latest.observed_at.micros())
        > MAX_EVIDENCE_AGE_MICROS
    {
        return Err(NotCurrent::Aged);
    }
    Ok(())
}

/// Why the store refused a site operation, beyond the asset store's own
/// refusals (not an owner, not found).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refusal {
    /// The name is not a canonical site name.
    Target(TargetRefusal),
    /// The workspace already has a live site with this target.
    Exists,
    /// The workspace already has [`MAX_LIVE_SITES`] live sites.
    Limit,
    /// The workspace made [`MAX_DAILY_CHANGES`] registrations, challenges and
    /// policies in the last day.
    DailyLimit,
    /// Another read of the same name is under way.
    VerificationUnderWay,
    /// The name, or the workspace, was read for a proof as often as it may be
    /// in a day, whatever challenge or registration asked.
    VerificationLimit,
    /// As many of the workspace's reads, or of the deployment's, are under
    /// way as may be at once.
    ReadsUnderWay,
    /// The name, the workspace or the deployment was read as often as it may
    /// be for now. Which of them is not said: one of them speaks of others.
    ReadLimit,
    /// The deployment's operator has suspended reads of the site, of the
    /// workspace's sites or of all.
    Suspended,
    /// The method cannot prove a site of this kind.
    MethodUnfit,
    /// The policy's terms are out of range.
    Terms,
    /// The site is not verified, or its proof has expired.
    NotVerified,
    /// The observation is not admitted.
    Denied(Denial),
    /// The ticket names an observation already admitted, or already recorded.
    TicketUsed,
    /// The result arrived after a revocation, a removal or a new
    /// verification: it is refused, and the observation is marked stale.
    Stale,
}

impl Refusal {
    /// The reason as the store and the audit record it.
    #[must_use]
    pub const fn reason(self) -> &'static str {
        match self {
            Self::Target(refusal) => refusal.reason(),
            Self::Exists => "site_exists",
            Self::Limit => "site_limit",
            Self::DailyLimit => "site_daily_limit",
            Self::VerificationUnderWay => "site_verification_under_way",
            Self::VerificationLimit => "site_verification_limit",
            Self::ReadsUnderWay => "site_reads_under_way",
            Self::ReadLimit => "site_read_limit",
            Self::Suspended => "site_suspended",
            Self::MethodUnfit => "site_method_unfit",
            Self::Terms => "site_policy_terms",
            Self::NotVerified => "site_not_verified",
            Self::Denied(denial) => denial.reason(),
            Self::TicketUsed => "site_ticket_used",
            Self::Stale => "site_observation_stale",
        }
    }
}

#[cfg(test)]
mod tests;
