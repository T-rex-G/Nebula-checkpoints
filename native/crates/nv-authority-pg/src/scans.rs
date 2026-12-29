//! Code security scans (NX-5, ADR-113): the durable job a worker runs, kept
//! by the asset store under the same role and the same transactions.
//!
//! A principal enqueues a scan after the control plane admitted it; a worker
//! claims it under a lease whose token only the worker sees (the store keeps
//! its digest), renews it, and ends it. Every worker step reads the scan by
//! its lease, then the authority it was admitted under and the requester's
//! membership now, and hands them to the caller's decision, in the same
//! transaction as the write that follows: a revoked authority, a moved epoch,
//! a lapsed membership or a requested cancellation stops the work, and a
//! publication either lands whole with the scan's success or not at all.

use std::sync::PoisonError;

use nv_authority::session::Instant;
use serde::Serialize;
use sqlx::Row;
use sqlx::postgres::PgRow;

use crate::StoreError;
use crate::assets::{AUTHORITY, AssetStore, Authorised, Outcome, Refused, Scope, authorised};
use crate::head::{Asked, keep_head};
use crate::lookups::{bind_advisories, strand, sweep};

/// What a scan may spend, and how often it may be tried.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Budget {
    pub files: u32,
    pub bytes: u64,
    pub seconds: u32,
    pub attempts: u8,
}

impl Budget {
    pub const DEFAULT: Self = Self {
        files: 5_000,
        bytes: 64 * 1024 * 1024,
        seconds: 600,
        attempts: 3,
    };
}

/// A scan the control plane admitted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Admitted<'a> {
    pub asset_id: &'a str,
    pub authority_id: &'a str,
    pub authority_epoch: u64,
    pub idempotency_key: &'a str,
    /// The default branch and the commit it is at, as GitHub was asked for this request, and from before it was.
    pub branch: &'a str,
    pub commit_sha: &'a str,
    pub asked: std::time::Instant,
    pub engine_version: &'a str,
    pub ruleset: &'a str,
    pub budget: Budget,
}

/// A scan to record, and why: a person's request, or the watch it is made for.
pub(crate) struct NewScan<'a> {
    pub workspace: &'a str,
    pub asset: &'a str,
    pub authority: &'a str,
    pub epoch: u64,
    /// Whose standing it runs under: who asked for it, or approved the watch.
    pub requested_by: &'a str,
    pub key: &'a str,
    pub commit: &'a str,
    pub engine_version: &'a str,
    pub ruleset: &'a str,
    pub budget: Budget,
    /// `person`, or what the watch acted on (`crate::watch::Trigger`).
    pub trigger: &'a str,
    pub watch: Option<&'a str>,
}

/// How long a lapsed attempt waits, per attempt made, before the scan may be
/// claimed again: after its lease ends plus `attempts` times this, so a
/// failure that repeats is not retried at once by the same starved worker.
pub const RETRY_BACKOFF_SECONDS: u32 = 30;

/// The most scans one workspace may have queued or running at once. At
/// [`Budget::DEFAULT`]'s 600 seconds a scan, one worker reaches the last of
/// ten within an hour and a half; a request past that is refused rather than
/// left waiting longer, audited, and records nothing. An asset has at most
/// one live scan, so only a workspace with more selected repositories than
/// this meets the bound, and the claim's order keeps its backlog from holding
/// off another workspace's scans.
pub const LIVE_SCANS_PER_WORKSPACE: u32 = 10;

/// The most scans that run at once, of every workspace, however many workers
/// ask: past it a claim is given nothing and the scans stay queued. A running
/// scan has at most a step and a heartbeat outstanding, so four hold half of
/// the sixteen requests the plane serves at once and leave the rest to
/// people. Raise it with the plane's own bounds, not alone.
pub const RUNNING_SCANS: u32 = 4;

/// What the last claim of a scan found: whether any worker asks at all, and
/// whether every place ([`RUNNING_SCANS`]) was taken. Kept by the process
/// that answers claims, for as long as it runs, and in no table.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct QueueSeen {
    /// When a worker last asked for a scan, by the database's clock; none
    /// since this process started.
    pub worker_asked_at: Option<String>,
    pub full: bool,
}

/// Where a scan is (migration 043), from admission to its end.
pub const STAGES: [&str; 8] = [
    "queued",
    "claimed",
    "listing",
    "reading",
    "analysing",
    "scanning",
    "publishing",
    "finished",
];

/// How many of how many a worker says it has done in its stage.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct Counted {
    pub done: i32,
    pub total: i32,
}

/// What a worker says with its heartbeat (043): one of the stages it works
/// in and, while it counts, how many of how many. The control plane has held
/// it to that shape.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Progress {
    pub stage: &'static str,
    pub counted: Option<Counted>,
}

/// A scan as the workspace sees it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ScanView {
    pub scan_id: String,
    pub asset_id: String,
    pub full_name: String,
    pub commit: String,
    pub engine: String,
    pub engine_version: String,
    pub ruleset: String,
    pub state: String,
    pub reason: String,
    /// Why it was made: `person`, or a watch's `push`, `schedule` or `catch_up` (056).
    pub trigger: String,
    pub requested_at: String,
    /// When its first attempt was claimed; none while it has only queued.
    pub started_at: Option<String>,
    /// When the broker recorded the commit's tree.
    pub listed_at: Option<String>,
    pub finished_at: Option<String>,
    pub finding_count: Option<i32>,
    /// Attempts claimed so far, of the most it may have.
    pub attempts: i32,
    pub max_attempts: i32,
    /// One of [`STAGES`], and when it was entered.
    pub stage: String,
    pub stage_at: String,
    /// The worker's own count in that stage, when it gave one.
    pub progress: Option<Counted>,
    /// When the scan last moved on: a broker step or a heartbeat that said where it was.
    pub last_progress_at: Option<String>,
    /// The stage the latest attempt that did not succeed had reached.
    pub failed_stage: Option<String>,
    /// For a running scan whose lease lapsed, with attempts left and not
    /// asked to stop: when it may be claimed again. Else none.
    pub retry_at: Option<String>,
    /// For a queued scan: how many of its workspace's scans queued before it,
    /// which the claim takes first. None once it has left the queue.
    pub queued_ahead: Option<i32>,
    /// For a running scan whose latest attempt's lease lapsed: when it did.
    /// None while an attempt holds it, after an earlier one lapsed too.
    pub lapsed_at: Option<String>,
    /// The store's clock when this was read, to measure the times above against.
    pub observed_at: String,
}

/// A finding as the engine reported it: no source text.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Finding {
    pub finding_id: String,
    pub rule_id: String,
    pub category: String,
    pub severity: String,
    pub verdict: String,
    pub title: String,
    pub why: String,
    pub fix: String,
    pub path: Option<String>,
    pub line: Option<i32>,
    /// How the engine came to it (version 1); none for a finding published
    /// before evidence was kept.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub evidence: Option<Evidence>,
    /// A dependency finding's advisories (ADR-114 §5). From the worker, what
    /// the engine's own detail named: a claim. Read back, only those the
    /// plane's own lookups for the scan named (`nv_code_scan_finding_advisories`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub advisories: Vec<Advisory>,
    /// How the claims were bound at publication: `not_applicable`,
    /// `unasked`, `stale`, `unavailable`, `checked` or `verified`; none for
    /// a finding published before (047). Never taken from the worker.
    #[serde(default, skip_deserializing, skip_serializing_if = "Option::is_none")]
    pub advisory_binding: Option<String>,
}

/// One advisory a dependency finding names: its id, and the CVE it is an
/// alias of, if any. Unknown fields are refused.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Advisory {
    pub id: String,
    #[serde(default)]
    pub cve: Option<String>,
    /// The scan's lookup whose answer named the id (051); the asset's
    /// dependencies read gives when it was fetched and its answer's SHA-256.
    /// Never taken from the worker; none for one kept before.
    #[serde(default, skip_deserializing, skip_serializing_if = "Option::is_none")]
    pub query_lookup_id: Option<String>,
    /// The scan's lookup whose OSV record named the CVE, likewise.
    #[serde(default, skip_deserializing, skip_serializing_if = "Option::is_none")]
    pub record_lookup_id: Option<String>,
}

/// A finding's advisory columns, of `nv_code_scan_findings f`: how its
/// claims were bound, and the advisories kept for it, as JSON text (sqlx is
/// built without its JSON types, ADR-111 §7), read by [`kept_of`].
pub(crate) const ADVISORY_COLUMNS: &str = "f.advisory_binding,
    (SELECT json_agg(json_build_array(a.advisory_id, a.cve, a.query_lookup_id, a.record_lookup_id) ORDER BY a.advisory_id)::text
       FROM nv_code_scan_finding_advisories a WHERE a.scan_id = f.scan_id AND a.finding_id = f.finding_id) AS advisories";

/// The advisories in [`ADVISORY_COLUMNS`]' text.
fn kept_of(text: &str) -> Option<Vec<Advisory>> {
    type Row = (String, Option<String>, Option<String>, Option<String>);
    let rows: Vec<Row> = serde_json::from_str(text).ok()?;
    Some(
        rows.into_iter()
            .map(|(id, cve, query_lookup_id, record_lookup_id)| Advisory {
                id,
                cve,
                query_lookup_id,
                record_lookup_id,
            })
            .collect(),
    )
}

/// The most steps a finding's trace keeps.
pub const TRACE_STEPS: usize = 32;

/// The limits a worker names when the engine stopped its trace (T1): at its
/// deadline, or past its heap ceiling. No other `analysis_` limit is known.
pub const ANALYSIS_LIMITS: [&str; 2] = ["analysis_time_limit", "analysis_memory_limit"];

/// The languages a coverage's trace ledger counts files of (`analysis.traced`).
pub const TRACED_LANGUAGES: [&str; 5] = ["javascript", "python", "go", "java", "php"];

/// A finding's evidence, version 1 (041): how the engine came to it, in the
/// engine's words and the places it names. Never a value or a line of the
/// source. Unknown fields are refused, every text is bounded, and every
/// place a step names is held to the attempt's released files at
/// publication.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Evidence {
    pub v: u8,
    pub kind: String,
    #[serde(default)]
    pub trace: Vec<TraceStep>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub trace_truncated: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reach: Option<Reach>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub origin: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub blocker: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub check: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub standards: Option<Standards>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subject: Option<Subject>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub secret: Option<SecretMark>,
    /// The scanned repository waives it: by a note beside the code (`source`)
    /// or in its own policy file (`policy`). It decides nothing here.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub waived: Option<String>,
}

/// The most lines a credential's finding names.
pub const SECRET_LINES: usize = 20;

/// A committed credential as the keyed pass names it (ADR-120): the detector
/// that matched, how many times in the file, and on which lines. Never the
/// value, a part of it, its length or a digest of it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SecretMark {
    pub rule: String,
    pub count: u32,
    /// None for a file named by its kind alone (a keystore), which is not read.
    #[serde(default)]
    pub lines: Vec<i32>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub truncated: bool,
    /// How the credential was wrapped in the file, when it was.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub encoding: Option<String>,
}

impl SecretMark {
    fn holds(&self) -> bool {
        (1..=64).contains(&self.rule.len())
            && self
                .rule
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
            && self.count >= 1
            && self.lines.len() <= SECRET_LINES
            && self.lines.first().is_none_or(|line| *line >= 1)
            && self.lines.is_sorted_by(|a, b| a < b)
            && self
                .encoding
                .as_deref()
                .is_none_or(|encoding| encoding == "base64")
    }
}

/// One step of a traced flow: where, its role, and the engine's note.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TraceStep {
    pub path: String,
    pub line: i32,
    pub role: String,
    pub note: String,
}

/// The endpoint a finding is reached from, as the surface map read it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Reach {
    pub method: String,
    pub route: Option<String>,
    pub auth: String,
    pub framework: Option<String>,
}

/// The standards the finding's rule maps to.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Standards {
    pub cwe: String,
    pub cwe_name: Option<String>,
    pub owasp: Option<String>,
    pub owasp_name: Option<String>,
    pub top25: Option<u8>,
}

/// What a dependency, licence or credential finding is about: short words
/// and flags, never the credential.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Subject {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub package: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ecosystem: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub licence: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub credential: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resembles: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fixed: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub direct: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dev: Option<bool>,
}

/// Text of one to `max` bytes with no control character.
fn words(value: &str, max: usize) -> bool {
    !value.is_empty() && value.len() <= max && !value.chars().any(char::is_control)
}

fn maybe(value: Option<&String>, max: usize) -> bool {
    value.is_none_or(|value| words(value, max))
}

impl Evidence {
    /// Well formed: version 1, a known kind, known roles and guards, bounded
    /// words, and standards in their own notation. Where the places point is
    /// the store's question at publication, not this one.
    #[must_use]
    pub fn holds(&self) -> bool {
        let digits = |text: &str| !text.is_empty() && text.bytes().all(|b| b.is_ascii_digit());
        let cwe = |text: &str| {
            text.strip_prefix("CWE-")
                .is_some_and(|n| n.len() <= 5 && digits(n))
        };
        // OWASP Top 10 notation: "A03:2025", a category and an edition.
        let owasp = |text: &str| {
            text.strip_prefix('A')
                .and_then(|rest| rest.split_once(':'))
                .is_some_and(|(n, year)| {
                    n.len() == 2 && digits(n) && year.len() == 4 && digits(year)
                })
        };
        let steps = self.trace.len() <= TRACE_STEPS
            && self.trace.iter().all(|step| {
                words(&step.path, 4096)
                    && step.line >= 1
                    && matches!(step.role.as_str(), "entrypoint" | "propagation" | "sink")
                    && step.note.len() <= 200
                    && !step.note.chars().any(char::is_control)
            });
        let reach = self.reach.as_ref().is_none_or(|reach| {
            words(&reach.method, 16)
                && maybe(reach.route.as_ref(), 512)
                && matches!(
                    reach.auth.as_str(),
                    "guarded" | "unknown" | "open" | "platform"
                )
                && maybe(reach.framework.as_ref(), 64)
        });
        let standards = self.standards.as_ref().is_none_or(|standards| {
            cwe(&standards.cwe)
                && maybe(standards.cwe_name.as_ref(), 200)
                && standards.owasp.as_deref().is_none_or(owasp)
                && maybe(standards.owasp_name.as_ref(), 120)
                && standards.top25.is_none_or(|rank| (1..=25).contains(&rank))
        });
        let subject = self.subject.as_ref().is_none_or(|subject| {
            maybe(subject.package.as_ref(), 214)
                && maybe(subject.version.as_ref(), 128)
                && maybe(subject.ecosystem.as_ref(), 32)
                && maybe(subject.licence.as_ref(), 128)
                && maybe(subject.credential.as_ref(), 120)
                && maybe(subject.resembles.as_ref(), 214)
                && maybe(subject.fixed.as_ref(), 128)
        });
        self.v == 1
            && matches!(
                self.kind.as_str(),
                "fact" | "pattern" | "traced" | "surface"
            )
            && steps
            && reach
            && maybe(self.origin.as_ref(), 64)
            && maybe(self.blocker.as_ref(), 600)
            && maybe(self.check.as_ref(), 600)
            && standards
            && subject
            && self.secret.as_ref().is_none_or(SecretMark::holds)
            && self
                .waived
                .as_deref()
                .is_none_or(|by| matches!(by, "source" | "policy"))
    }
}

/// A scan a worker holds: what it needs to do the work, and the lease token,
/// given once.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Claimed {
    pub scan_id: String,
    pub workspace_id: String,
    pub asset_id: String,
    pub lease_token: String,
    pub commit_sha: String,
    pub budget: Budget,
    /// What is left of the budget's time, counted from the first attempt's
    /// start: the time every attempt shares, and the most this one may take.
    pub remaining_seconds: u32,
    /// What is left of the budget's files and bytes, as every attempt's
    /// reservations charged them: the most this one may reserve.
    pub remaining_files: u64,
    pub remaining_bytes: u64,
}

/// A worker's step, held to the lease: the scan, its authority now, and
/// whether its requester is still an active owner.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Step {
    pub scan_id: String,
    pub workspace_id: String,
    pub asset_id: String,
    pub requested_by: String,
    pub authority_id: String,
    pub authority_epoch: u64,
    pub commit_sha: String,
    pub cancel_requested: bool,
    /// Whether the scan has run longer than its budget allows.
    pub out_of_time: bool,
    pub budget: Budget,
    /// The broker's own records of the scan's source.
    pub served: Served,
    /// The Uranus ruleset the claiming worker declared.
    pub ruleset_digest: Option<String>,
    /// The requester's role, when still an active member.
    pub role: Option<String>,
    pub authority: Option<Authorised>,
    pub now: Instant,
}

/// One entry of the commit's tree as the broker recorded it: a blob it may
/// serve, or an entry it never follows, with its kind.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TreeFile {
    pub path: String,
    /// `blob`, `symlink`, `submodule` or `unsupported_entry`.
    pub kind: String,
    pub sha: Option<String>,
    pub size: Option<u64>,
}

/// The commit's tree as recorded for a scan.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Listing {
    pub files: Vec<TreeFile>,
    pub truncated: bool,
}

/// What the broker may do for one blob request, by its own records.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reserve {
    /// Ask GitHub for it: its listed size is charged against the budget
    /// first, and stays charged whatever comes back.
    Granted,
    /// Larger than one file may be: not asked for, not charged.
    TooLarge,
}

/// What the broker may do for a batch of blob requests, by its own records.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Batch {
    /// Each blob as one request for it would be answered, in the order asked:
    /// granted and charged, or too large and neither.
    Reserved(Vec<Reserve>),
    /// The blobs granted would carry more than one batch may: nothing is
    /// reserved or charged, and the scan goes on.
    TooMuch,
}

/// What GitHub answered for a reserved blob, as the broker found it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Delivered {
    /// Text of this many bytes and lines, and the blob asked for (git's id
    /// over them is its sha). A newline ends a line, and what follows the
    /// last one is a line too: at least one.
    Text(u64, u32),
    /// The blob, but not text.
    NotText,
    /// Larger than one read may be, whatever its listing said.
    TooLarge,
    /// No answer, an error, or bytes that are not the blob asked for.
    Unavailable,
}

impl Delivered {
    const fn outcome(self) -> &'static str {
        match self {
            Self::Text(..) => "released",
            Self::NotText => "not_text",
            Self::TooLarge => "too_large",
            Self::Unavailable => "unavailable",
        }
    }
}

/// What the broker has recorded of a scan's source, by its own count.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Served {
    /// Distinct blobs reserved, and the listed bytes charged for every
    /// reserved read: the budget's counts, never refunded.
    pub reserved_files: u64,
    pub reserved_bytes: u64,
    /// Distinct blobs released to the worker, and the bytes of every release.
    pub released_files: u64,
    pub released_bytes: u64,
    /// Whether the commit's tree is recorded, and whether GitHub truncated it.
    pub listed: bool,
    pub tree_truncated: bool,
}

/// How a worker's step was judged by the caller.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    Go,
    /// Stop the scan for good, with this reason: `fenced` when the authority
    /// no longer covers it, `cancelled` or `failed` otherwise.
    Stop(Ending, &'static str),
}

/// A scan's terminal state other than success.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ending {
    Failed,
    Cancelled,
    Fenced,
}

impl Ending {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Failed => "failed",
            Self::Cancelled => "cancelled",
            Self::Fenced => "fenced",
        }
    }
}

fn budget_of(row: &PgRow) -> Result<Budget, sqlx::Error> {
    let number = |column: &str| -> Result<i64, sqlx::Error> { row.try_get::<i64, _>(column) };
    let fit =
        |value: i64| u32::try_from(value).map_err(|_| sqlx::Error::Decode("a budget fits".into()));
    Ok(Budget {
        files: fit(number("budget_files")?)?,
        bytes: u64::try_from(number("budget_bytes")?)
            .map_err(|_| sqlx::Error::Decode("a budget fits".into()))?,
        seconds: fit(number("budget_seconds")?)?,
        attempts: u8::try_from(number("max_attempts")?)
            .map_err(|_| sqlx::Error::Decode("a budget fits".into()))?,
    })
}

/// `retry_text` is the claim's own test (`claim_scan`), with
/// [`RETRY_BACKOFF_SECONDS`] written out: the store's tests hold the two to it.
/// A scan asked to stop, with no attempt left or no time, is never claimed
/// again, so it has none. Once a lease lapsed, `failed_stage` is the stage that attempt
/// reached, which the next claim or sweep records. `queued_ahead` counts one
/// workspace's queue, which admission holds to [`LIVE_SCANS_PER_WORKSPACE`].
const VIEW: &str = "SELECT s.scan_id::text, s.asset_id::text, r.full_name, s.commit_sha, s.engine, s.engine_version, s.ruleset, s.state, s.reason, s.trigger,
       to_char(s.requested_at AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS\"Z\"') AS requested_text,
       to_char(s.started_at AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS\"Z\"') AS started_text,
       to_char(s.listed_at AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS\"Z\"') AS listed_text,
       to_char(s.finished_at AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS\"Z\"') AS finished_text, s.finding_count,
       s.attempts, s.max_attempts, s.stage, to_char(s.stage_at AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS\"Z\"') AS stage_text,
       s.progress_done, s.progress_total,
       to_char(s.last_progress_at AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS\"Z\"') AS progress_text,
       CASE WHEN s.state = 'running' AND s.lease_expires_at < clock_timestamp() THEN s.stage ELSE s.failed_stage END AS failed_stage,
       to_char(CASE WHEN s.state = 'running' AND s.lease_expires_at < clock_timestamp()
                     AND s.attempts < s.max_attempts AND NOT s.cancel_requested
                     AND s.seconds_used + extract(epoch FROM s.lease_expires_at - s.claimed_at) < s.budget_seconds
                    THEN s.lease_expires_at + s.attempts * make_interval(secs => 30) END AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS\"Z\"') AS retry_text,
       CASE WHEN s.state = 'queued' THEN
         (SELECT count(*) FROM nv_code_scans q
           WHERE q.workspace_id = s.workspace_id AND q.state = 'queued' AND (q.requested_at, q.scan_id) < (s.requested_at, s.scan_id))::int4
       END AS queued_ahead,
       to_char(CASE WHEN s.state = 'running' AND s.lease_expires_at < clock_timestamp() THEN s.lease_expires_at END
               AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS\"Z\"') AS lapsed_text,
       to_char(clock_timestamp() AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS\"Z\"') AS observed_text
  FROM nv_code_scans s JOIN nv_asset_repositories r ON r.asset_id = s.asset_id AND r.workspace_id = s.workspace_id";

fn view(row: &PgRow) -> Result<ScanView, sqlx::Error> {
    let done: Option<i32> = row.try_get("progress_done")?;
    let total: Option<i32> = row.try_get("progress_total")?;
    Ok(ScanView {
        scan_id: row.try_get("scan_id")?,
        asset_id: row.try_get("asset_id")?,
        full_name: row.try_get("full_name")?,
        commit: row.try_get("commit_sha")?,
        engine: row.try_get("engine")?,
        engine_version: row.try_get("engine_version")?,
        ruleset: row.try_get("ruleset")?,
        state: row.try_get("state")?,
        reason: row.try_get("reason")?,
        trigger: row.try_get("trigger")?,
        requested_at: row.try_get("requested_text")?,
        started_at: row.try_get("started_text")?,
        listed_at: row.try_get("listed_text")?,
        finished_at: row.try_get("finished_text")?,
        finding_count: row.try_get("finding_count")?,
        attempts: row.try_get("attempts")?,
        max_attempts: row.try_get("max_attempts")?,
        stage: row.try_get("stage")?,
        stage_at: row.try_get("stage_text")?,
        progress: done.zip(total).map(|(done, total)| Counted { done, total }),
        last_progress_at: row.try_get("progress_text")?,
        failed_stage: row.try_get("failed_stage")?,
        retry_at: row.try_get("retry_text")?,
        queued_ahead: row.try_get("queued_ahead")?,
        lapsed_at: row.try_get("lapsed_text")?,
        observed_at: row.try_get("observed_text")?,
    })
}

/// A finding read back: the columns of `nv_code_scan_findings`, its
/// evidence read as text (sqlx is built without its JSON types, ADR-111 §7).
pub(crate) fn finding_of(row: &PgRow) -> Result<Finding, sqlx::Error> {
    Ok(Finding {
        finding_id: row.try_get("finding_id")?,
        rule_id: row.try_get("rule_id")?,
        category: row.try_get("category")?,
        severity: row.try_get("severity")?,
        verdict: row.try_get("verdict")?,
        title: row.try_get("title")?,
        why: row.try_get("why")?,
        fix: row.try_get("fix")?,
        path: row.try_get("path")?,
        line: row.try_get("line")?,
        evidence: row
            .try_get::<Option<String>, _>("evidence")?
            .and_then(|text| serde_json::from_str::<Evidence>(&text).ok()),
        advisories: row
            .try_get::<Option<String>, _>("advisories")?
            .and_then(|text| kept_of(&text))
            .unwrap_or_default(),
        advisory_binding: row.try_get("advisory_binding")?,
    })
}

pub(crate) fn digest(token: &str) -> String {
    use sha2::{Digest, Sha256};
    Sha256::digest(token.as_bytes())
        .iter()
        .fold(String::with_capacity(64), |mut out, byte| {
            use std::fmt::Write;
            let _ = write!(out, "{byte:02x}");
            out
        })
}

fn count_of(row: &PgRow, column: &str) -> Result<u64, sqlx::Error> {
    u64::try_from(row.try_get::<i64, _>(column)?).map_err(|_| sqlx::Error::Decode("a count".into()))
}

fn as_i64<T: TryInto<i64>>(value: T) -> Result<i64, sqlx::Error> {
    value
        .try_into()
        .map_err(|_| sqlx::Error::Decode("a value fits PostgreSQL's bigint".into()))
}

impl AssetStore {
    /// Records an admitted scan for an owner, once: the scan an idempotency
    /// key already names (of this asset; another asset's refuses), or the one
    /// already live for the asset, is answered instead. Otherwise `judge`
    /// decides on the asset's authority as it stands in this transaction, so
    /// nothing admitted under an authority that has since moved is queued; two
    /// requests at once with one key record one scan. A new scan of a workspace
    /// that has [`LIVE_SCANS_PER_WORKSPACE`] queued or running is refused
    /// (`QueueFull`), audited, and records nothing but where GitHub said that
    /// the branch is.
    ///
    /// # Errors
    ///
    /// Any [`StoreError`].
    #[allow(clippy::too_many_lines)] // one transaction's steps, kept in order where they are read
    pub async fn enqueue_scan<J>(
        &self,
        principal: &str,
        workspace: &str,
        admitted: &Admitted<'_>,
        judge: J,
        correlation: &str,
    ) -> Outcome<ScanView>
    where
        J: FnOnce(Option<&Authorised>) -> Result<(), &'static str> + Send + 'static,
    {
        let owned = (
            principal.to_owned(),
            workspace.to_owned(),
            admitted.asset_id.to_owned(),
            admitted.authority_id.to_owned(),
            admitted.authority_epoch,
            admitted.idempotency_key.to_owned(),
            admitted.commit_sha.to_owned(),
            admitted.engine_version.to_owned(),
            admitted.ruleset.to_owned(),
            admitted.budget,
            correlation.to_owned(),
        );
        let told = (admitted.branch.to_owned(), admitted.asked);
        self.transact(Scope::Owner { principal, workspace }, move |c| {
            Box::pin(async move {
                let (p, w, a, authority, epoch, key, commit, version, ruleset, budget, k) = owned;
                let (branch, asked) = told;
                // A request that waited reads an earlier one's scan below, and a
                // retry is answered with its scan whatever the count.
                admission(c, &w).await?;
                let existing = earlier(c, &w, &key, &a).await?;
                if existing.as_ref().is_some_and(|(_, asset)| *asset != a) {
                    return Ok(Err(Refused::KeyReused));
                }
                // Held until the end, and read below where a scan is recorded: a
                // revocation or fence that lands meanwhile waits for it, and one
                // before it is read there.
                hold_authority(c, &w, &a).await?;
                // Where GitHub said that the branch is, whatever becomes of the
                // request: one that is answered with the scan under way, or that
                // finds no room, has asked all the same.
                let asked = Asked::Ago(asked.elapsed());
                keep_head(c, [&w, &a], (&authority, epoch), [&branch, &commit], asked).await?;
                let scan = if let Some((scan, _)) = existing {
                    scan
                } else {
                    let live: i64 = sqlx::query_scalar(
                        "SELECT count(*) FROM (SELECT 1 FROM nv_code_scans
                                                WHERE workspace_id = $1::uuid AND state IN ('queued', 'running') LIMIT $2) live",
                    )
                    .bind(&w)
                    .bind(i64::from(LIVE_SCANS_PER_WORKSPACE))
                    .fetch_one(&mut *c)
                    .await?;
                    if live >= i64::from(LIVE_SCANS_PER_WORKSPACE) {
                        sqlx::query(
                            "INSERT INTO nv_asset_audit(audit_id, workspace_id, stage, decision, reason, correlation_id, actor_principal_id, authority_id, asset_id)
                             VALUES (gen_random_uuid(), $1::uuid, 'admission', 'deny', $2, $3, $4::uuid, $5::uuid, $6::uuid)",
                        )
                        .bind(&w)
                        .bind(Refused::QueueFull.reason())
                        .bind(&k)
                        .bind(&p)
                        .bind(&authority)
                        .bind(&a)
                        .execute(&mut *c)
                        .await?;
                        return Ok(Ok(Err(Refused::QueueFull)));
                    }
                    let now = match sqlx::query(AUTHORITY)
                        .bind(&w)
                        .bind(&a)
                        .fetch_optional(&mut *c)
                        .await?
                    {
                        Some(found) => Some(authorised(&found)?),
                        None => None,
                    };
                    if let Err(reason) = judge(now.as_ref()) {
                        sqlx::query(
                            "INSERT INTO nv_asset_audit(audit_id, workspace_id, stage, decision, reason, correlation_id, actor_principal_id, authority_id, asset_id)
                             VALUES (gen_random_uuid(), $1::uuid, 'admission', 'deny', $2, $3, $4::uuid, $5::uuid, $6::uuid)",
                        )
                        .bind(&w)
                        .bind(reason)
                        .bind(&k)
                        .bind(&p)
                        .bind(&authority)
                        .bind(&a)
                        .execute(&mut *c)
                        .await?;
                        return Ok(Ok(Err(Refused::AuthorityChanged)));
                    }
                    let new = NewScan {
                        workspace: &w,
                        asset: &a,
                        authority: &authority,
                        epoch,
                        requested_by: &p,
                        key: &key,
                        commit: &commit,
                        engine_version: &version,
                        ruleset: &ruleset,
                        budget,
                        trigger: "person",
                        watch: None,
                    };
                    let inserted = insert_scan(c, &new).await?;
                    // The requester's standing, held, read after the insert: a
                    // suspension or removal that committed first refuses (and
                    // the insert is undone); one that comes later waits. After
                    // the insert, because its reference to the principal waits
                    // for a status change in progress, which waits for this.
                    if inserted.is_some() && standing(c, &w, &p).await?.as_deref() != Some("owner") {
                        return Ok(Err(Refused::NotOwner));
                    }
                    // A request at the same time with the same key, or for the
                    // same asset, recorded its scan first: that one is the answer.
                    let Some(scan) = inserted else {
                        return match earlier(c, &w, &key, &a).await? {
                            Some((scan, asset)) if asset == a => {
                                let row = sqlx::query(sqlx::AssertSqlSafe(format!("{VIEW} WHERE s.workspace_id = $1::uuid AND s.scan_id = $2::uuid")))
                                    .bind(&w)
                                    .bind(&scan)
                                    .fetch_one(&mut *c)
                                    .await?;
                                Ok(Ok(Ok(view(&row)?)))
                            }
                            Some(_) => Ok(Err(Refused::KeyReused)),
                            None => Err(sqlx::Error::RowNotFound),
                        };
                    };
                    sqlx::query(
                        "INSERT INTO nv_asset_audit(audit_id, workspace_id, stage, decision, reason, correlation_id, actor_principal_id, authority_id, asset_id, job_id)
                         VALUES (gen_random_uuid(), $1::uuid, 'admission', 'allow', 'admitted', $2, $3::uuid, $4::uuid, $5::uuid, $6::uuid)",
                    )
                    .bind(&w)
                    .bind(&k)
                    .bind(&p)
                    .bind(&authority)
                    .bind(&a)
                    .bind(&scan)
                    .execute(&mut *c)
                    .await?;
                    scan
                };
                let row = sqlx::query(sqlx::AssertSqlSafe(format!("{VIEW} WHERE s.workspace_id = $1::uuid AND s.scan_id = $2::uuid")))
                    .bind(&w)
                    .bind(&scan)
                    .fetch_one(&mut *c)
                    .await?;
                Ok(Ok(Ok(view(&row)?)))
            })
        })
        .await
        // A refusal it audits is committed (`transact` rolls back an `Err`), then given.
        .map(Result::flatten)
    }

    /// The workspace's scans of an asset, newest first (at most fifty).
    ///
    /// # Errors
    ///
    /// Any [`StoreError`].
    pub async fn scans(
        &self,
        principal: &str,
        workspace: &str,
        asset_id: &str,
    ) -> Outcome<Vec<ScanView>> {
        let (w, a) = (workspace.to_owned(), asset_id.to_owned());
        self.snapshot(Scope::Owner { principal, workspace }, move |c| {
            Box::pin(async move {
                let rows = sqlx::query(sqlx::AssertSqlSafe(format!(
                    "{VIEW} WHERE s.workspace_id = $1::uuid AND s.asset_id = $2::uuid ORDER BY s.requested_at DESC LIMIT 50"
                )))
                .bind(&w)
                .bind(&a)
                .fetch_all(&mut *c)
                .await?;
                Ok(Ok(rows.iter().map(view).collect::<Result<Vec<_>, _>>()?))
            })
        })
        .await
    }

    /// One scan with its findings and coverage.
    ///
    /// # Errors
    ///
    /// Any [`StoreError`].
    pub async fn scan(
        &self,
        principal: &str,
        workspace: &str,
        scan_id: &str,
    ) -> Outcome<(ScanView, Vec<Finding>, Option<serde_json::Value>)> {
        let (w, id) = (workspace.to_owned(), scan_id.to_owned());
        self.snapshot(Scope::Owner { principal, workspace }, move |c| {
            Box::pin(async move {
                let Some(row) = sqlx::query(sqlx::AssertSqlSafe(format!("{VIEW} WHERE s.workspace_id = $1::uuid AND s.scan_id = $2::uuid")))
                    .bind(&w)
                    .bind(&id)
                    .fetch_optional(&mut *c)
                    .await?
                else {
                    return Ok(Err(Refused::Unknown));
                };
                let scan = view(&row)?;
                // Read as text: sqlx is built without its JSON types (ADR-111 §7).
                let coverage: Option<String> = sqlx::query_scalar("SELECT coverage::text FROM nv_code_scans WHERE scan_id = $1::uuid")
                    .bind(&id)
                    .fetch_one(&mut *c)
                    .await?;
                let coverage = coverage.and_then(|text| serde_json::from_str::<serde_json::Value>(&text).ok());
                let findings = sqlx::query(sqlx::AssertSqlSafe(format!(
                    "SELECT f.finding_id, f.rule_id, f.category, f.severity, f.verdict, f.title, f.why, f.fix, f.path, f.line, f.evidence::text AS evidence,
                            {ADVISORY_COLUMNS}
                       FROM nv_code_scan_findings f
                      WHERE f.workspace_id = $1::uuid AND f.scan_id = $2::uuid
                      ORDER BY CASE f.severity WHEN 'critical' THEN 0 WHEN 'serious' THEN 1 ELSE 2 END, f.path NULLS LAST, f.line NULLS LAST, f.finding_id",
                )))
                .bind(&w)
                .bind(&id)
                .fetch_all(&mut *c)
                .await?
                .iter()
                .map(finding_of)
                .collect::<Result<Vec<_>, sqlx::Error>>()?;
                Ok(Ok((scan, findings, coverage)))
            })
        })
        .await
    }

    /// What the last claim found ([`QueueSeen`]).
    #[must_use]
    pub fn queue(&self) -> QueueSeen {
        self.queue
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// Cancels a scan for an owner: a queued scan ends at once, and so does
    /// one whose lease lapsed, with no worker needed to say so; a running one
    /// is asked to stop, and its worker ends it at its next step. A scan that
    /// has already ended is answered with its state, and nothing is written.
    ///
    /// # Errors
    ///
    /// Any [`StoreError`].
    pub async fn cancel_scan(
        &self,
        principal: &str,
        workspace: &str,
        scan_id: &str,
        correlation: &str,
    ) -> Outcome<String> {
        let (p, w, id, k) = (
            principal.to_owned(),
            workspace.to_owned(),
            scan_id.to_owned(),
            correlation.to_owned(),
        );
        self.transact(
            Scope::Owner {
                principal,
                workspace,
            },
            move |c| {
                Box::pin(async move {
                    // now(), one time for the whole statement, as the claim's sweeps have it.
                    const OVER: &str = "(state = 'queued' OR lease_expires_at < now())";
                    let asked: Option<(String, String, String, String)> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
                        "UPDATE nv_code_scans
                        SET cancel_requested = true,
                            state = CASE WHEN {OVER} THEN 'cancelled' ELSE state END,
                            reason = CASE WHEN {OVER} THEN 'cancelled' ELSE reason END,
                            finished_at = CASE WHEN {OVER} THEN now() ELSE finished_at END,
                            failed_stage = CASE WHEN {OVER} THEN stage ELSE failed_stage END,
                            stage_at = CASE WHEN {OVER} THEN clock_timestamp() ELSE stage_at END,
                            stage = CASE WHEN {OVER} THEN 'finished' ELSE stage END,
                            progress_done = CASE WHEN {OVER} THEN NULL ELSE progress_done END,
                            progress_total = CASE WHEN {OVER} THEN NULL ELSE progress_total END,
                            lease_owner = CASE WHEN {OVER} THEN NULL ELSE lease_owner END,
                            lease_digest = CASE WHEN {OVER} THEN NULL ELSE lease_digest END,
                            lease_expires_at = CASE WHEN {OVER} THEN NULL ELSE lease_expires_at END
                      WHERE workspace_id = $1::uuid AND scan_id = $2::uuid AND state IN ('queued', 'running')
                  RETURNING state, asset_id::text, authority_id::text,
                            -- Where it stood: a scan that ended here ended there; a running one is still at its stage.
                            CASE WHEN state = 'cancelled' THEN failed_stage ELSE stage END"
                    )))
                    .bind(&w)
                    .bind(&id)
                    .fetch_optional(&mut *c)
                    .await?;
                    let Some((state, asset, authority, reached)) = asked else {
                        let ended: Option<String> = sqlx::query_scalar(
                            "SELECT state FROM nv_code_scans WHERE workspace_id = $1::uuid AND scan_id = $2::uuid",
                        )
                        .bind(&w)
                        .bind(&id)
                        .fetch_optional(&mut *c)
                        .await?;
                        return Ok(ended.ok_or(Refused::Unknown));
                    };
                    sqlx::query(
                        "INSERT INTO nv_asset_audit(audit_id, workspace_id, stage, decision, reason, correlation_id, actor_principal_id,
                                                    authority_id, asset_id, job_id, scan_stage)
                         VALUES (gen_random_uuid(), $1::uuid, 'cancel', 'record', 'cancel_requested', $2, $3::uuid, $4::uuid, $5::uuid, $6::uuid, $7)",
                    )
                    .bind(&w)
                    .bind(&k)
                    .bind(&p)
                    .bind(&authority)
                    .bind(&asset)
                    .bind(&id)
                    .bind(&reached)
                    .execute(&mut *c)
                    .await?;
                    // A lapsed attempt ended here leaves the record the claim's
                    // sweep would have left, and no lookup still `asking`.
                    if state == "cancelled" && reached != "queued" {
                        sqlx::query(
                            "INSERT INTO nv_asset_audit(audit_id, workspace_id, at, stage, decision, reason, correlation_id, authority_id, asset_id, job_id, scan_stage)
                             VALUES (gen_random_uuid(), $1::uuid, clock_timestamp(), 'scan', 'record', 'cancelled', $2, $3::uuid, $4::uuid, $5::uuid, $6)",
                        )
                        .bind(&w)
                        .bind(&k)
                        .bind(&authority)
                        .bind(&asset)
                        .bind(&id)
                        .bind(&reached)
                        .execute(&mut *c)
                        .await?;
                        strand(c, Some(&id), &k).await?;
                    }
                    Ok(Ok(state))
                })
            },
        )
        .await
    }

    /// Gives a worker a scan that is queued, or whose lease lapsed (its worker
    /// is gone) with attempts left and its backoff waited out
    /// ([`RETRY_BACKOFF_SECONDS`] per attempt made): of the workspace whose
    /// scans hold the fewest live leases, and between equals the one a worker
    /// was given a scan of longest ago or never, a retry counting as a turn
    /// like a first attempt; its oldest. A lapsed scan without attempts or
    /// without time fails, and one whose cancellation was asked for ends
    /// cancelled, whatever its attempts. Each of those, and each attempt
    /// started, is an audit row with the stage the scan had reached. `None`
    /// when there is nothing to do, when [`RUNNING_SCANS`] already run, or
    /// when another claim is choosing at this moment: the worker asks again.
    ///
    /// One claim chooses at a time, so each reads what the one before it
    /// took: the bound is hard, and the turns hold with several workers as
    /// with one. A claim that finds another choosing does not wait for it,
    /// and so holds no connection of the plane's few.
    ///
    /// # Errors
    ///
    /// [`StoreError::Migrating`], [`StoreError::Schema`], or any other [`StoreError`].
    #[allow(clippy::too_many_lines)] // one claim's sweeps and its record, in the order they run
    pub async fn claim_scan(
        &self,
        worker: &str,
        lease_token: &str,
        lease_seconds: u32,
        ruleset_digest: &str,
        correlation: &str,
    ) -> Result<Option<Claimed>, StoreError> {
        let (worker, token, ruleset, k) = (
            worker.to_owned(),
            lease_token.to_owned(),
            ruleset_digest.to_owned(),
            correlation.to_owned(),
        );
        let queue = std::sync::Arc::clone(&self.queue);
        self.transact(Scope::System, move |c| {
            Box::pin(async move {
                let alone: bool = sqlx::query_scalar("SELECT pg_try_advisory_xact_lock(hashtext('nv.scan-claim'), 0)")
                    .fetch_one(&mut *c)
                    .await?;
                if !alone {
                    return Ok(Ok(None));
                }
                // What its owner asked for is what a lapsed scan ends as: cancelled
                // first, then failed for want of attempts, then for want of time
                // (the time its attempts held a lease for, this one's to its end).
                for (reason, ending) in [
                    (
                        "cancelled",
                        "state = 'cancelled', reason = 'cancelled' WHERE state IN ('queued', 'running') AND cancel_requested
                                 AND (state = 'queued' OR lease_expires_at < now())",
                    ),
                    (
                        "attempts_spent",
                        "state = 'failed', reason = 'attempts_spent'
                          WHERE state = 'running' AND lease_expires_at < now() AND attempts >= max_attempts",
                    ),
                    (
                        "time_budget",
                        "state = 'failed', reason = 'time_budget'
                          WHERE state = 'running' AND lease_expires_at < now()
                            AND seconds_used + extract(epoch FROM lease_expires_at - claimed_at) >= budget_seconds",
                    ),
                ] {
                    sqlx::query(sqlx::AssertSqlSafe(format!(
                        "WITH ended AS (
                           UPDATE nv_code_scans SET finished_at = now(), lease_owner = NULL, lease_digest = NULL, lease_expires_at = NULL,
                                  failed_stage = stage, stage = 'finished', stage_at = clock_timestamp(), progress_done = NULL, progress_total = NULL,
                                  {ending}
                           RETURNING scan_id, workspace_id, authority_id, asset_id, failed_stage)
                         INSERT INTO nv_asset_audit(audit_id, workspace_id, at, stage, decision, reason, correlation_id, authority_id, asset_id, job_id, scan_stage)
                         SELECT gen_random_uuid(), workspace_id, clock_timestamp(), 'scan', 'record', '{reason}', $1, authority_id, asset_id, scan_id, failed_stage
                           FROM ended"
                    )))
                    .bind(&k)
                    .execute(&mut *c)
                    .await?;
                }
                // Charges stranded `asking`, of any scan, those of scans that ended long ago included.
                strand(c, None, &k).await?;
                sweep(c).await?;
                let (asked_at, full): (String, bool) = sqlx::query_as(
                    "SELECT to_char(clock_timestamp() AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS\"Z\"'),
                            (SELECT count(*) FROM nv_code_scans WHERE state = 'running' AND lease_expires_at >= now()) >= $1",
                )
                .bind(i64::from(RUNNING_SCANS))
                .fetch_one(&mut *c)
                .await?;
                *queue.lock().unwrap_or_else(PoisonError::into_inner) = QueueSeen { worker_asked_at: Some(asked_at), full };
                if full {
                    return Ok(Ok(None));
                }
                let row = sqlx::query(
                    "WITH picked AS (
                        SELECT scan_id, state = 'running' AS lapsed, stage AS reached FROM nv_code_scans s
                         WHERE state = 'queued'
                            OR (state = 'running' AND lease_expires_at + attempts * make_interval(secs => $5) < now())
                         -- Fair between workspaces: the one whose scans hold the fewest live
                         -- leases first, then the one served longest ago or never, then the
                         -- oldest request, so one workspace's backlog cannot hold off
                         -- another's scans (the indexes of 049 and 052). What another claim
                         -- took is committed: this one holds the claim's lock.
                         ORDER BY (SELECT count(*) FROM nv_code_scans r
                                    WHERE r.workspace_id = s.workspace_id AND r.state = 'running' AND r.lease_expires_at >= now()),
                                  (SELECT max(r.claimed_at) FROM nv_code_scans r WHERE r.workspace_id = s.workspace_id) NULLS FIRST,
                                  requested_at, scan_id
                         FOR UPDATE SKIP LOCKED LIMIT 1)
                     UPDATE nv_code_scans s
                        SET state = 'running', reason = 'running', attempts = s.attempts + 1, lease_owner = $1, lease_digest = $2,
                            files_released = 0, bytes_released = 0,
                            lease_expires_at = clock_timestamp() + make_interval(secs => $3), started_at = COALESCE(s.started_at, now()),
                            -- The attempt before is charged to the end of its lease, never the time with no worker.
                            seconds_used = CASE WHEN p.lapsed THEN s.seconds_used + GREATEST(0, ceil(extract(epoch FROM s.lease_expires_at - s.claimed_at)))::int4
                                                ELSE s.seconds_used END,
                            claimed_at = clock_timestamp(),
                            ruleset_digest = $4, stage = 'claimed', stage_at = clock_timestamp(), progress_done = NULL, progress_total = NULL,
                            last_progress_at = clock_timestamp(),
                            failed_stage = CASE WHEN p.lapsed THEN p.reached ELSE s.failed_stage END
                       FROM picked p
                      WHERE s.scan_id = p.scan_id
                  RETURNING s.scan_id::text, s.workspace_id::text, s.authority_id::text, s.asset_id::text, p.lapsed, p.reached,
                            s.commit_sha, s.budget_files::int8, s.budget_bytes, s.budget_seconds::int8, s.max_attempts::int8,
                            GREATEST(0, s.budget_seconds - s.seconds_used)::int8 AS remaining,
                            GREATEST(0, s.budget_files::int8 - s.files_served::int8) AS remaining_files,
                            GREATEST(0, s.budget_bytes::int8 - s.bytes_served::int8) AS remaining_bytes",
                )
                .bind(&worker)
                .bind(digest(&token))
                .bind(f64::from(lease_seconds.clamp(5, 300)))
                .bind(&ruleset)
                .bind(f64::from(RETRY_BACKOFF_SECONDS))
                .fetch_optional(&mut *c)
                .await?;
                let Some(row) = row else {
                    return Ok(Ok(None));
                };
                let scan: String = row.try_get("scan_id")?;
                let lapsed: bool = row.try_get("lapsed")?;
                let reached: String = row.try_get("reached")?;
                // The attempt before lapsed where it stood; this one starts. In
                // that order, by the clock, so the record reads in order.
                for (reason, stage) in [
                    ("lease_lapsed", reached.as_str()),
                    ("attempt_started", "claimed"),
                ]
                .into_iter()
                .filter(|(reason, _)| lapsed || *reason == "attempt_started")
                {
                    sqlx::query(
                        "INSERT INTO nv_asset_audit(audit_id, workspace_id, at, stage, decision, reason, correlation_id, authority_id, asset_id, job_id, scan_stage)
                         VALUES (gen_random_uuid(), $1::uuid, clock_timestamp(), 'scan', 'record', $2, $3, $4::uuid, $5::uuid, $6::uuid, $7)",
                    )
                    .bind(row.try_get::<String, _>("workspace_id")?)
                    .bind(reason)
                    .bind(&k)
                    .bind(row.try_get::<String, _>("authority_id")?)
                    .bind(row.try_get::<String, _>("asset_id")?)
                    .bind(&scan)
                    .bind(stage)
                    .execute(&mut *c)
                    .await?;
                }
                Ok(Ok(Some(Claimed {
                    scan_id: scan,
                    workspace_id: row.try_get("workspace_id")?,
                    asset_id: row.try_get("asset_id")?,
                    lease_token: token.clone(),
                    commit_sha: row.try_get("commit_sha")?,
                    budget: budget_of(&row)?,
                    remaining_seconds: u32::try_from(row.try_get::<i64, _>("remaining")?).unwrap_or(u32::MAX),
                    remaining_files: count_of(&row, "remaining_files")?,
                    remaining_bytes: count_of(&row, "remaining_bytes")?,
                })))
            })
        })
        .await?
        .map_err(|_| StoreError::Unavailable)
    }

    /// A worker's step: the scan held to its lease, judged by `judge` with its
    /// authority and its requester's membership read now, then renewed or
    /// ended in the same transaction. A lease that is not this scan's live
    /// one refuses (`Unknown`).
    ///
    /// # Errors
    ///
    /// Any [`StoreError`].
    pub async fn step<J>(
        &self,
        scan_id: &str,
        lease_token: &str,
        renew_seconds: u32,
        judge: J,
        correlation: &str,
    ) -> Outcome<(Step, Verdict)>
    where
        J: FnOnce(&Step) -> Verdict + Send + 'static,
    {
        self.heartbeat(
            scan_id,
            lease_token,
            renew_seconds,
            None,
            judge,
            correlation,
        )
        .await
    }

    /// A worker's heartbeat: a [`AssetStore::step`] that, when the worker
    /// says where it is, records its stage and count in the same transaction,
    /// before it is judged, so a scan that stops there stops at that stage.
    ///
    /// # Errors
    ///
    /// Any [`StoreError`].
    pub async fn heartbeat<J>(
        &self,
        scan_id: &str,
        lease_token: &str,
        renew_seconds: u32,
        progress: Option<Progress>,
        judge: J,
        correlation: &str,
    ) -> Outcome<(Step, Verdict)>
    where
        J: FnOnce(&Step) -> Verdict + Send + 'static,
    {
        let (id, lease, k) = (
            scan_id.to_owned(),
            digest(lease_token),
            correlation.to_owned(),
        );
        self.transact(Scope::System, move |c| {
            Box::pin(async move {
                let Some(step) = held(c, &id, &lease).await? else {
                    return Ok(Err(Refused::Unknown));
                };
                if let Some(said) = progress {
                    advance(c, &id, said.stage, said.counted).await?;
                }
                let verdict = judge(&step);
                match verdict {
                    Verdict::Go => {
                        renew(c, &id, renew_seconds).await?;
                    }
                    Verdict::Stop(ending, reason) => {
                        end(c, &id, ending, reason, &k).await?;
                        audit_step(c, &step, "deny", reason, &k).await?;
                    }
                }
                Ok(Ok((step, verdict)))
            })
        })
        .await
    }

    /// A worker's last step: the findings and coverage land with the scan's
    /// success only if `judge` lets them, in one transaction; otherwise the
    /// scan ends as `judge` says and nothing is published.
    ///
    /// # Errors
    ///
    /// Any [`StoreError`].
    #[allow(clippy::too_many_arguments)]
    pub async fn publish_scan<J>(
        &self,
        scan_id: &str,
        lease_token: &str,
        ruleset_digest: &str,
        findings: Vec<Finding>,
        coverage: serde_json::Value,
        judge: J,
        correlation: &str,
    ) -> Outcome<Verdict>
    where
        J: FnOnce(&Step) -> Verdict + Send + 'static,
    {
        let (id, lease, k, declared) = (
            scan_id.to_owned(),
            digest(lease_token),
            correlation.to_owned(),
            ruleset_digest.to_owned(),
        );
        self.transact(Scope::System, move |c| {
            Box::pin(async move {
                let Some(step) = held(c, &id, &lease).await? else {
                    return Ok(Err(Refused::Unknown));
                };
                advance(c, &id, "publishing", None).await?;
                let verdict = judge(&step);
                if let Verdict::Stop(ending, reason) = verdict {
                    end(c, &id, ending, reason, &k).await?;
                    audit_step(c, &step, "deny", reason, &k).await?;
                    return Ok(Ok(verdict));
                }
                let mut coverage = coverage;
                if let Some(reason) = contradiction(c, &step, &declared, &findings, &mut coverage).await? {
                    end(c, &id, Ending::Failed, "publication_invalid", &k).await?;
                    audit_step(c, &step, "deny", reason, &k).await?;
                    return Ok(Ok(Verdict::Stop(Ending::Failed, "publication_invalid")));
                }
                strand(c, Some(&id), &k).await?;
                let bound = match bind_advisories(c, &step, &findings).await? {
                    Ok(bound) => bound,
                    Err(reason) => {
                        end(c, &id, Ending::Failed, "publication_invalid", &k).await?;
                        audit_step(c, &step, "deny", reason, &k).await?;
                        return Ok(Ok(Verdict::Stop(Ending::Failed, "publication_invalid")));
                    }
                };
                let version: String = sqlx::query_scalar("SELECT engine_version FROM nv_code_scans WHERE scan_id = $1::uuid")
                    .bind(&id)
                    .fetch_one(&mut *c)
                    .await?;
                for (finding, bound) in findings.iter().zip(bound) {
                    insert_finding(c, &step, &id, &version, &declared, finding, bound).await?;
                }
                let count: i64 = sqlx::query_scalar("SELECT count(*) FROM nv_code_scan_findings WHERE scan_id = $1::uuid")
                    .bind(&id)
                    .fetch_one(&mut *c)
                    .await?;
                // Recorded while the scan is still publishing, so the row says the stage it published from.
                audit_step(c, &step, "allow", "published", &k).await?;
                sqlx::query(
                    "UPDATE nv_code_scans SET state = 'succeeded', reason = 'published', finished_at = now(), coverage = $2::jsonb,
                            finding_count = $3, lease_owner = NULL, lease_digest = NULL, lease_expires_at = NULL,
                            stage = 'finished', stage_at = clock_timestamp(), last_progress_at = clock_timestamp(),
                            progress_done = NULL, progress_total = NULL
                      WHERE scan_id = $1::uuid",
                )
                .bind(&id)
                .bind(coverage.to_string())
                .bind(i32::try_from(count).unwrap_or(i32::MAX))
                .execute(&mut *c)
                .await?;
                sqlx::query(CHANGE).bind(&id).execute(&mut *c).await?;
                Ok(Ok(Verdict::Go))
            })
        })
        .await
    }
}

/// What this scan kept of what it changed ([`CHANGE`]), in one opening of its
/// coverage, which is long. Two results that are both silent of what the
/// repository waives were held alike when they were published. What either
/// lacks says nothing, so such a one is told as alike to none.
pub(crate) fn changed(scan: &str) -> String {
    format!(
        "(SELECT k.change || CASE WHEN k.waived = 'listed' THEN '{{}}'::jsonb ELSE '{{\"alike\": false}}'::jsonb END
            FROM jsonb_to_record({scan}.coverage) AS k(change jsonb, waived text))"
    )
}

/// Keeps beside a result's coverage what it changed ([`crate::activity::Change`]),
/// once the scan has succeeded: against the asset's result before it, chosen as
/// findings.rs chooses the previous one. The worker has no say in it. A result
/// without one is of a release whose worker could not say which sources were
/// asked, and nothing is alike to it. Nor is anything to one that does not list
/// what the repository waives (`waived`): what it lacks says nothing.
const CHANGE: &str = "WITH this AS (
        SELECT * FROM nv_code_scans WHERE scan_id = $1::uuid
     ), before AS (
        SELECT s.* FROM nv_code_scans s JOIN this ON this.workspace_id = s.workspace_id AND this.asset_id = s.asset_id
         WHERE s.state = 'succeeded' AND s.scan_id <> this.scan_id AND s.finished_at <= this.finished_at
         ORDER BY s.finished_at DESC, s.scan_id LIMIT 1
     )
     UPDATE nv_code_scans n SET coverage = n.coverage || jsonb_build_object('change', jsonb_build_object(
              'findings', this.finding_count,
              'complete', COALESCE((this.coverage ->> 'complete')::boolean, false),
              'since', before.commit_sha,
              'added', (SELECT count(*) FROM nv_code_scan_findings f WHERE before.scan_id IS NOT NULL AND f.scan_id = this.scan_id
                           AND NOT EXISTS (SELECT 1 FROM nv_code_scan_findings o WHERE o.scan_id = before.scan_id AND o.finding_id = f.finding_id)),
              'gone', (SELECT count(*) FROM nv_code_scan_findings o WHERE o.scan_id = before.scan_id
                          AND NOT EXISTS (SELECT 1 FROM nv_code_scan_findings f WHERE f.scan_id = this.scan_id AND f.finding_id = o.finding_id)),
              'alike', COALESCE((this.coverage ->> 'complete')::boolean AND (before.coverage ->> 'complete')::boolean
                          AND this.ruleset_digest = before.ruleset_digest AND before.coverage ? 'change'
                          AND (this.coverage -> 'secrets' ->> 'scheme') IS NOT DISTINCT FROM (before.coverage -> 'secrets' ->> 'scheme')
                          AND this.coverage ->> 'waived' = 'listed' AND before.coverage ->> 'waived' = 'listed'
                          AND NOT EXISTS (
                             SELECT 1 FROM unnest(ARRAY['advisories', 'licences', 'registry']) AS source
                              WHERE this.coverage -> 'limits' ? ('dependency_' || source || '_incomplete') OR before.coverage -> 'limits' ? ('dependency_' || source || '_incomplete')
                                 OR (this.coverage -> 'limits' ? ('dependency_' || source || '_not_checked')) <> (before.coverage -> 'limits' ? ('dependency_' || source || '_not_checked'))), false)))
       FROM this LEFT JOIN before ON true
      WHERE n.scan_id = this.scan_id";

/// The scan an idempotency key names in the workspace, or else the one live
/// for the asset: its id and its asset.
async fn earlier(
    c: &mut sqlx::PgConnection,
    workspace: &str,
    key: &str,
    asset: &str,
) -> Result<Option<(String, String)>, sqlx::Error> {
    sqlx::query_as(
        "SELECT scan_id::text, asset_id::text FROM nv_code_scans
          WHERE workspace_id = $1::uuid AND (idempotency_key = $2 OR (asset_id = $3::uuid AND state IN ('queued', 'running')))
          ORDER BY (idempotency_key = $2) DESC, requested_at DESC LIMIT 1",
    )
    .bind(workspace)
    .bind(key)
    .bind(asset)
    .fetch_optional(&mut *c)
    .await
}

/// What in a publication the broker's own records contradict, if anything.
/// The worker's coverage is its claim; the broker holds it to what it knows
/// of its own: the tree it recorded, what it reserved and what it released.
/// It cannot know what the worker analysed, only that the worker cannot have
/// analysed text it was never given, so:
///
/// - the ruleset is the one the claim declared;
/// - a finding names a path of the tree, and a finding that cites a line
///   names a file whose text was released (one that names a path alone, as
///   the repository-level rules do, may name any path of the tree);
/// - the worker read no more files than were released, counts its tree as
///   the broker listed it (`filesInTree`), and its counts agree with each
///   other (read and unreadable within eligible, eligible within the blobs);
/// - it says the tree truncated exactly when GitHub did;
/// - it says complete only when it read every file it called eligible and
///   none was unreadable, over a whole tree of blobs, none withheld, none
///   answered as other than text, none asked for and never answered, at
///   least one released when there was any to release, and no limit stopped
///   its trace;
/// - its trace ledger (`analysis`) counts no more files traced or cut, nor
///   failed, than it read.
///
/// The broker's own numbers are written beside the claim (`broker`), so the
/// two are never confused.
#[allow(clippy::too_many_lines)] // one publication's checks, each beside the facts it reads
async fn contradiction(
    c: &mut sqlx::PgConnection,
    step: &Step,
    declared: &str,
    findings: &[Finding],
    coverage: &mut serde_json::Value,
) -> Result<Option<&'static str>, sqlx::Error> {
    if !step.served.listed {
        return Ok(Some("tree_not_listed"));
    }
    if step.ruleset_digest.as_deref() != Some(declared) {
        return Ok(Some("ruleset_mismatch"));
    }
    let (paths, lines): (Vec<String>, Vec<Option<i32>>) = findings
        .iter()
        .filter_map(|finding| finding.path.clone().map(|path| (path, finding.line)))
        .unzip();
    // Released means released in this attempt: what an earlier worker of the
    // scan was given is nothing this one read.
    let (outside, unreleased_lines, path_only): (i64, i64, i64) = sqlx::query_as(
        "SELECT count(*) FILTER (WHERE f.path IS NULL),
                count(*) FILTER (WHERE f.path IS NOT NULL AND named.line IS NOT NULL AND f.released_attempt IS DISTINCT FROM s.attempts),
                count(*) FILTER (WHERE f.path IS NOT NULL AND f.released_attempt IS DISTINCT FROM s.attempts)
           FROM unnest($2::text[], $3::int4[]) AS named(path, line)
           JOIN nv_code_scans s ON s.scan_id = $1::uuid
           LEFT JOIN nv_code_scan_files f ON f.scan_id = $1::uuid AND f.path = named.path",
    )
    .bind(&step.scan_id)
    .bind(&paths)
    .bind(&lines)
    .fetch_one(&mut *c)
    .await?;
    if outside > 0 {
        return Ok(Some("finding_outside_tree"));
    }
    if unreleased_lines > 0 {
        return Ok(Some("finding_line_unreleased"));
    }
    // Every line a finding, a trace step or a credential names is held to
    // the length of the file the broker released to this attempt: a line
    // past it, or a step in a file it did not release, names text the
    // worker never had.
    let (step_paths, step_lines): (Vec<String>, Vec<i32>) = findings
        .iter()
        .filter_map(|finding| {
            finding
                .evidence
                .as_ref()
                .map(|evidence| (finding, evidence))
        })
        .flat_map(|(finding, evidence)| {
            let steps = evidence
                .trace
                .iter()
                .map(|step| (step.path.clone(), step.line));
            let marked = evidence
                .secret
                .iter()
                .flat_map(|secret| &secret.lines)
                .map(|line| (finding.path.clone().unwrap_or_default(), *line));
            steps.chain(marked)
        })
        .unzip();
    let (beyond, astray): (i64, i64) = sqlx::query_as(
        "SELECT (SELECT count(*) FROM unnest($2::text[], $3::int4[]) AS named(path, line)
                   JOIN nv_code_scan_files f ON f.scan_id = s.scan_id AND f.path = named.path
                  WHERE named.line IS NOT NULL AND f.released_attempt = s.attempts AND (f.lines IS NULL OR named.line > f.lines)),
                (SELECT count(*) FROM unnest($4::text[], $5::int4[]) AS step(path, line)
                   LEFT JOIN nv_code_scan_files f ON f.scan_id = s.scan_id AND f.path = step.path AND f.kind = 'blob'
                  WHERE f.path IS NULL OR f.released_attempt IS DISTINCT FROM s.attempts OR f.lines IS NULL OR step.line > f.lines)
           FROM nv_code_scans s WHERE s.scan_id = $1::uuid",
    )
    .bind(&step.scan_id)
    .bind(&paths)
    .bind(&lines)
    .bind(&step_paths)
    .bind(&step_lines)
    .fetch_one(&mut *c)
    .await?;
    if beyond > 0 {
        return Ok(Some("finding_line_beyond_file"));
    }
    if astray > 0 {
        return Ok(Some("trace_outside_release"));
    }
    // Paths, not blob ids: two paths with the same content are two files,
    // both released by one release of their blob.
    let files: (i64, i64, i64, i64, i64, i64, i64, i64) = sqlx::query_as(
        "SELECT count(*) FILTER (WHERE f.kind = 'blob'), count(*) FILTER (WHERE f.kind <> 'blob'),
                count(*) FILTER (WHERE f.kind = 'blob' AND f.served),
                count(*) FILTER (WHERE f.kind = 'blob' AND f.released_attempt = s.attempts),
                count(*) FILTER (WHERE f.kind = 'blob' AND (f.withheld OR f.delivery = 'too_large')),
                count(*) FILTER (WHERE f.kind = 'blob' AND f.delivery = 'not_text'),
                count(*) FILTER (WHERE f.kind = 'blob' AND f.delivery = 'unavailable'),
                count(*) FILTER (WHERE f.kind = 'blob' AND f.served AND (f.delivery IS NULL OR (f.delivery = 'released' AND f.released_attempt <> s.attempts)))
           FROM nv_code_scan_files f JOIN nv_code_scans s ON s.scan_id = f.scan_id WHERE f.scan_id = $1::uuid",
    )
    .bind(&step.scan_id)
    .fetch_one(&mut *c)
    .await?;
    let (blobs, others, reserved, released, withheld, not_text, unavailable, unanswered) = files;
    let number = |value: i64| u64::try_from(value).unwrap_or(0);
    let said = |key: &str| coverage.get(key).and_then(serde_json::Value::as_u64);
    let (Some(in_tree), Some(eligible), Some(read), Some(unreadable)) = (
        said("filesInTree"),
        said("eligible"),
        said("read"),
        said("unreadable"),
    ) else {
        return Ok(Some("coverage_malformed"));
    };
    // The credential pass reads what the broker released, too.
    let searched = coverage
        .get("secrets")
        .and_then(|secrets| secrets.get("read"))
        .and_then(serde_json::Value::as_u64)
        .unwrap_or(0);
    if read > number(released) || searched > number(released) {
        return Ok(Some("coverage_exceeds_released"));
    }
    if in_tree != number(blobs).saturating_add(number(others)) {
        return Ok(Some("coverage_tree_mismatch"));
    }
    if read.saturating_add(unreadable) > eligible || eligible > number(blobs) {
        return Ok(Some("coverage_counts_inconsistent"));
    }
    if coverage
        .get("treeTruncated")
        .and_then(serde_json::Value::as_bool)
        != Some(step.served.tree_truncated)
    {
        return Ok(Some("coverage_truncation_mismatch"));
    }
    let whole = coverage
        .get("complete")
        .and_then(serde_json::Value::as_bool)
        == Some(true);
    // Complete is the worker's own word that it read every eligible file;
    // the broker holds it to its own counts too.
    let short = read != eligible
        || unreadable > 0
        || step.served.tree_truncated
        || others > 0
        || withheld > 0
        || not_text > 0
        || unavailable > 0
        || unanswered > 0
        || (blobs > 0 && released == 0);
    let trace_stopped = coverage
        .get("limits")
        .and_then(serde_json::Value::as_array)
        .is_some_and(|limits| {
            limits
                .iter()
                .filter_map(serde_json::Value::as_str)
                .any(|limit| ANALYSIS_LIMITS.contains(&limit))
        });
    if whole && (short || trace_stopped) {
        return Ok(Some("coverage_overstated"));
    }
    if let Some(analysis) = coverage.get("analysis") {
        let counted = |key: &str| {
            analysis
                .get(key)
                .and_then(serde_json::Value::as_u64)
                .unwrap_or(0)
        };
        let traced = analysis
            .get("traced")
            .and_then(serde_json::Value::as_object)
            .map_or(0, |languages| {
                languages
                    .values()
                    .filter_map(serde_json::Value::as_u64)
                    .fold(0_u64, u64::saturating_add)
            });
        if traced.saturating_add(counted("cut")) > read || counted("failed") > read {
            return Ok(Some("coverage_counts_inconsistent"));
        }
    }
    // The classes are the worker's count of the tree under the engine's
    // selection: no more files than the broker listed, no more released
    // than it released, and counted under the ruleset the scan runs.
    if let Some(classes) = coverage
        .get("classes")
        .and_then(serde_json::Value::as_object)
    {
        let total = |key: &str| {
            classes
                .values()
                .filter_map(|counts| counts.get(key).and_then(serde_json::Value::as_u64))
                .fold(0_u64, u64::saturating_add)
        };
        let named = coverage
            .get("policy")
            .and_then(|policy| policy.get("ruleset"))
            .and_then(serde_json::Value::as_str);
        if named != Some(declared) {
            return Ok(Some("coverage_policy_mismatch"));
        }
        let ineligible = |key: &str| {
            coverage
                .get("ineligible")
                .and_then(|counts| counts.get(key))
                .and_then(serde_json::Value::as_u64)
                .unwrap_or(0)
        };
        let listed = ["excluded", "unsupported", "size_unknown"]
            .iter()
            .map(|key| ineligible(key))
            .fold(total("inTree"), u64::saturating_add);
        if total("inTree") > number(blobs)
            || total("released") > number(released)
            || listed > number(blobs)
            || ineligible("not_followed") > number(others)
        {
            return Ok(Some("coverage_classes_exceed_broker"));
        }
    }
    if let Some(fields) = coverage.as_object_mut() {
        fields.insert(
            "broker".to_owned(),
            serde_json::json!({
                "filesListed": blobs,
                "entriesNotFollowed": others,
                "filesReserved": reserved,
                "filesReleased": released,
                "filesWithheld": withheld,
                "filesNotText": not_text,
                "filesUnavailable": unavailable,
                "filesUnanswered": unanswered,
                "bytesReserved": step.served.reserved_bytes,
                "bytesReleased": step.served.released_bytes,
                "findingsWithoutReleasedText": path_only,
                "treeTruncated": step.served.tree_truncated,
                "rulesetDigest": declared,
            }),
        );
    }
    Ok(None)
}

/// One workspace's admissions follow one another from here until the
/// transaction ends, so two at once cannot both find room under a bound.
pub(crate) async fn admission(
    c: &mut sqlx::PgConnection,
    workspace: &str,
) -> Result<(), sqlx::Error> {
    sqlx::query("SELECT pg_advisory_xact_lock(hashtext('nv.scan-admission'), hashtext($1))")
        .bind(workspace)
        .execute(&mut *c)
        .await?;
    Ok(())
}

/// Records an admitted scan. None when its workspace has one by its key, or its asset has a live one.
pub(crate) async fn insert_scan(
    c: &mut sqlx::PgConnection,
    new: &NewScan<'_>,
) -> Result<Option<String>, sqlx::Error> {
    sqlx::query_scalar(
        "INSERT INTO nv_code_scans(scan_id, workspace_id, asset_id, authority_id, authority_epoch, requested_by, idempotency_key,
                                   commit_sha, engine, engine_version, ruleset, state, reason, max_attempts,
                                   budget_files, budget_bytes, budget_seconds, trigger, watch_id)
         VALUES (gen_random_uuid(), $1::uuid, $2::uuid, $3::uuid, $4, $5::uuid, $6, $7, 'uranus', $8, $9, 'queued', 'admitted', $10, $11, $12, $13, $14, $15::uuid)
         ON CONFLICT DO NOTHING
         RETURNING scan_id::text",
    )
    .bind(new.workspace)
    .bind(new.asset)
    .bind(new.authority)
    .bind(as_i64(new.epoch)?)
    .bind(new.requested_by)
    .bind(new.key)
    .bind(new.commit)
    .bind(new.engine_version)
    .bind(new.ruleset)
    .bind(i32::from(new.budget.attempts))
    .bind(as_i64(new.budget.files)?)
    .bind(as_i64(new.budget.bytes)?)
    .bind(as_i64(new.budget.seconds)?)
    .bind(new.trigger)
    .bind(new.watch)
    .fetch_optional(&mut *c)
    .await
}

/// Holds an asset's authority still until the transaction ends: its
/// connection, then its live grants, in the order every change of them
/// takes them (connection, repository, grant; a deselection takes the grant
/// alone). A change either committed before, and the reads that follow see
/// it, or waits for this transaction. The locks are taken in statements of
/// their own and read after: a read in the locking statement would see the
/// rows it did not lock as they were before its wait.
///
/// The connection is taken exclusively (`FOR NO KEY UPDATE`), not shared:
/// PostgreSQL grants a share lock at once to a row other share lockers hold,
/// even while a change waits for it, so steps of the installation's other
/// scans could keep a revocation waiting past its bound. Exclusive lockers
/// queue in turn, a revocation among them. The steps of one installation's
/// scans therefore follow one another, each for milliseconds; and as every
/// step holds the connection before it shares a grant, those share locks
/// never overlap and cannot hold off a deselection either.
pub(crate) async fn hold_authority(
    c: &mut sqlx::PgConnection,
    workspace: &str,
    asset: &str,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "SELECT 1 FROM nv_asset_connections c
           JOIN nv_asset_repositories r ON r.connection_id = c.connection_id AND r.workspace_id = c.workspace_id
          WHERE r.workspace_id = $1::uuid AND r.asset_id = $2::uuid
            FOR NO KEY UPDATE OF c",
    )
    .bind(workspace)
    .bind(asset)
    .execute(&mut *c)
    .await?;
    sqlx::query(
        "SELECT 1 FROM nv_asset_grants WHERE workspace_id = $1::uuid AND asset_id = $2::uuid AND state = 'verified' FOR SHARE",
    )
    .bind(workspace)
    .bind(asset)
    .execute(&mut *c)
    .await?;
    Ok(())
}

/// The principal's role in the workspace when it is an active member, read
/// once its standing is held: a change of its status or of its membership
/// takes the same lock exclusively (migration 040), so it either committed
/// before this read or waits for this transaction. An advisory lock, not a
/// row lock: this role reads the identity tables and may not lock their rows.
pub(crate) async fn standing(
    c: &mut sqlx::PgConnection,
    workspace: &str,
    principal: &str,
) -> Result<Option<String>, sqlx::Error> {
    sqlx::query(
        "SELECT pg_advisory_xact_lock_shared(hashtext('nv.principal-standing'), hashtext($1))",
    )
    .bind(principal)
    .execute(&mut *c)
    .await?;
    // The membership tables' own row security reads the request principal.
    sqlx::query("SELECT set_config('nv.request_principal', $1, true)")
        .bind(principal)
        .execute(&mut *c)
        .await?;
    sqlx::query_scalar(
        "SELECT m.role FROM nv_account_workspace_members m JOIN nv_identity_principals p ON p.principal_id = m.principal_id
          WHERE m.workspace_id = $1::uuid AND m.principal_id = $2::uuid AND p.status = 'active'",
    )
    .bind(workspace)
    .bind(principal)
    .fetch_optional(&mut *c)
    .await
}

/// The scan the lease holds, with its authority and its requester's standing
/// as they are when it reads them, and the clock read after every wait.
///
/// Linearisation (ADR-113 §9): the scan's row is locked first, so one step of
/// a scan follows another; then the authority's rows and the requester's
/// standing are held (above), so a change of either commits wholly before
/// this transaction's reads or wholly after its commit. Whatever the caller
/// writes in this transaction therefore stands on facts no committed change
/// has since ended. The clock is read last: a lease that lapsed while the
/// step waited holds nothing, and a budget of time is judged at the moment
/// the step goes on.
pub(crate) async fn held(
    c: &mut sqlx::PgConnection,
    scan_id: &str,
    lease: &str,
) -> Result<Option<Step>, sqlx::Error> {
    let Some(row) = sqlx::query(
        "SELECT scan_id::text, workspace_id::text, asset_id::text, requested_by::text, authority_id::text, authority_epoch, commit_sha,
                cancel_requested, budget_files::int8, budget_bytes, budget_seconds::int8, max_attempts::int8,
                files_served::int8, bytes_served, files_released::int8, bytes_released,
                listed_at IS NOT NULL AS listed, COALESCE(tree_truncated, false) AS tree_truncated, ruleset_digest
           FROM nv_code_scans
          WHERE scan_id = $1::uuid AND state = 'running' AND lease_digest = $2
          FOR UPDATE",
    )
    .bind(scan_id)
    .bind(lease)
    .fetch_optional(&mut *c)
    .await?
    else {
        return Ok(None);
    };
    let workspace: String = row.try_get("workspace_id")?;
    let asset: String = row.try_get("asset_id")?;
    let requester: String = row.try_get("requested_by")?;
    hold_authority(c, &workspace, &asset).await?;
    let role = standing(c, &workspace, &requester).await?;
    let authority = match sqlx::query(AUTHORITY)
        .bind(&workspace)
        .bind(&asset)
        .fetch_optional(&mut *c)
        .await?
    {
        Some(found) => Some(authorised(&found)?),
        None => None,
    };
    // clock_timestamp(), not now(): now() is when the transaction began,
    // before any of the waits above.
    let (live, out_of_time, now_micros): (bool, Option<bool>, i64) = sqlx::query_as(
        "SELECT s.lease_expires_at > k.at, k.at > s.claimed_at + make_interval(secs => s.budget_seconds - s.seconds_used),
                (extract(epoch FROM k.at) * 1000000)::int8
           FROM nv_code_scans s, (SELECT clock_timestamp() AS at) k
          WHERE s.scan_id = $1::uuid",
    )
    .bind(scan_id)
    .fetch_one(&mut *c)
    .await?;
    if !live {
        return Ok(None);
    }
    let epoch: i64 = row.try_get("authority_epoch")?;
    Ok(Some(Step {
        scan_id: row.try_get("scan_id")?,
        workspace_id: workspace,
        asset_id: asset,
        requested_by: requester,
        authority_id: row.try_get("authority_id")?,
        authority_epoch: u64::try_from(epoch)
            .map_err(|_| sqlx::Error::Decode("an epoch".into()))?,
        commit_sha: row.try_get("commit_sha")?,
        cancel_requested: row.try_get("cancel_requested")?,
        out_of_time: out_of_time.unwrap_or(false),
        budget: budget_of(&row)?,
        served: Served {
            reserved_files: count_of(&row, "files_served")?,
            reserved_bytes: count_of(&row, "bytes_served")?,
            released_files: count_of(&row, "files_released")?,
            released_bytes: count_of(&row, "bytes_released")?,
            listed: row.try_get("listed")?,
            tree_truncated: row.try_get("tree_truncated")?,
        },
        ruleset_digest: row.try_get("ruleset_digest")?,
        role,
        authority,
        now: Instant::from_micros(now_micros),
    }))
}

/// Writes one published finding with how its advisory claims were bound,
/// and the advisories kept for it (ADR-114 §5). A second finding of the
/// same id writes nothing.
async fn insert_finding(
    c: &mut sqlx::PgConnection,
    step: &Step,
    scan_id: &str,
    version: &str,
    ruleset: &str,
    finding: &Finding,
    (binding, kept): (&'static str, Vec<Advisory>),
) -> Result<(), sqlx::Error> {
    let inserted = sqlx::query(
        "INSERT INTO nv_code_scan_findings(scan_id, workspace_id, finding_id, asset_id, commit_sha, engine_version, ruleset,
                                           rule_id, category, severity, verdict, title, why, fix, path, line, evidence, advisory_binding)
         VALUES ($1::uuid, $2::uuid, $3, $4::uuid, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17::jsonb, $18)
         ON CONFLICT (scan_id, finding_id) DO NOTHING",
    )
    .bind(scan_id)
    .bind(&step.workspace_id)
    .bind(&finding.finding_id)
    .bind(&step.asset_id)
    .bind(&step.commit_sha)
    .bind(version)
    .bind(ruleset)
    .bind(&finding.rule_id)
    .bind(&finding.category)
    .bind(&finding.severity)
    .bind(&finding.verdict)
    .bind(&finding.title)
    .bind(&finding.why)
    .bind(&finding.fix)
    .bind(&finding.path)
    .bind(finding.line)
    .bind(
        finding
            .evidence
            .as_ref()
            .map(serde_json::to_string)
            .transpose()
            .map_err(|error| sqlx::Error::Encode(error.into()))?,
    )
    .bind(binding)
    .execute(&mut *c)
    .await?
    .rows_affected();
    // Only the finding written keeps advisories: a second of the same id keeps nothing.
    if inserted == 1 && !kept.is_empty() {
        for one in kept {
            sqlx::query(
                "INSERT INTO nv_code_scan_finding_advisories(scan_id, workspace_id, finding_id, advisory_id, cve, query_lookup_id, record_lookup_id)
                 VALUES ($1::uuid, $2::uuid, $3, $4, $5, $6::uuid, $7::uuid) ON CONFLICT DO NOTHING",
            )
            .bind(scan_id)
            .bind(&step.workspace_id)
            .bind(&finding.finding_id)
            .bind(&one.id)
            .bind(&one.cve)
            .bind(&one.query_lookup_id)
            .bind(&one.record_lookup_id)
            .execute(&mut *c)
            .await?;
        }
    }
    Ok(())
}

/// Ends a scan other than in success, keeping the stage it stopped at, and
/// ends its charges stranded `asking` ([`strand`]).
pub(crate) async fn end(
    c: &mut sqlx::PgConnection,
    scan_id: &str,
    ending: Ending,
    reason: &str,
    correlation: &str,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "UPDATE nv_code_scans SET state = $2, reason = $3, finished_at = now(), lease_owner = NULL, lease_digest = NULL, lease_expires_at = NULL,
                failed_stage = stage, stage = 'finished', stage_at = clock_timestamp(), progress_done = NULL, progress_total = NULL
          WHERE scan_id = $1::uuid",
    )
    .bind(scan_id)
    .bind(ending.as_str())
    .bind(reason)
    .execute(&mut *c)
    .await?;
    strand(c, Some(scan_id), correlation).await
}

/// The scan moved on, now, to `stage`: entered anew, its time is now and
/// its counts start empty; counts said with it replace those kept.
async fn advance(
    c: &mut sqlx::PgConnection,
    scan_id: &str,
    stage: &str,
    counted: Option<Counted>,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "UPDATE nv_code_scans
            SET progress_done = CASE WHEN $3::int4 IS NOT NULL THEN $3 WHEN stage = $2 THEN progress_done END,
                progress_total = CASE WHEN $3::int4 IS NOT NULL THEN $4 WHEN stage = $2 THEN progress_total END,
                stage_at = CASE WHEN stage = $2 THEN stage_at ELSE clock_timestamp() END,
                stage = $2, last_progress_at = clock_timestamp()
          WHERE scan_id = $1::uuid",
    )
    .bind(scan_id)
    .bind(stage)
    .bind(counted.map(|counted| counted.done))
    .bind(counted.map(|counted| counted.total))
    .execute(&mut *c)
    .await?;
    Ok(())
}

/// A step in the asset audit, with the stage the scan stood at: its stage
/// while it runs, the one it stopped at once it has ended.
pub(crate) async fn audit_step(
    c: &mut sqlx::PgConnection,
    step: &Step,
    decision: &str,
    reason: &str,
    correlation: &str,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO nv_asset_audit(audit_id, workspace_id, stage, decision, reason, correlation_id, authority_id, asset_id, job_id, scan_stage)
         SELECT gen_random_uuid(), $1::uuid, 'scan', $2, $3, $4, $5::uuid, $6::uuid, $7::uuid,
                CASE WHEN s.state = 'running' THEN s.stage ELSE s.failed_stage END
           FROM nv_code_scans s WHERE s.scan_id = $7::uuid",
    )
    .bind(&step.workspace_id)
    .bind(decision)
    .bind(reason)
    .bind(correlation)
    .bind(&step.authority_id)
    .bind(&step.asset_id)
    .bind(&step.scan_id)
    .execute(&mut *c)
    .await?;
    Ok(())
}

/// The broker's records of a scan's source.
impl AssetStore {
    /// The commit's tree for a worker's step, judged first: recorded from
    /// `found` the first time (the caller read it from GitHub), then always
    /// answered from the record, so every read of the scan sees one tree.
    /// `None` when the tree is not recorded yet and `found` is not given.
    ///
    /// # Errors
    ///
    /// Any [`StoreError`].
    pub async fn record_tree<J>(
        &self,
        scan_id: &str,
        lease_token: &str,
        renew_seconds: u32,
        found: Option<Listing>,
        judge: J,
        correlation: &str,
    ) -> Outcome<(Step, Verdict, Option<Listing>)>
    where
        J: FnOnce(&Step) -> Verdict + Send + 'static,
    {
        let (id, lease, k) = (
            scan_id.to_owned(),
            digest(lease_token),
            correlation.to_owned(),
        );
        self.transact(Scope::System, move |c| {
            Box::pin(async move {
                let Some(step) = held(c, &id, &lease).await? else {
                    return Ok(Err(Refused::Unknown));
                };
                advance(c, &id, "listing", None).await?;
                let verdict = judge(&step);
                if let Verdict::Stop(ending, reason) = verdict {
                    end(c, &id, ending, reason, &k).await?;
                    audit_step(c, &step, "deny", reason, &k).await?;
                    return Ok(Ok((step, verdict, None)));
                }
                renew(c, &id, renew_seconds).await?;
                if !step.served.listed {
                    let Some(found) = found else {
                        return Ok(Ok((step, verdict, None)));
                    };
                    let paths: Vec<String> = found.files.iter().map(|file| file.path.clone()).collect();
                    let kinds: Vec<String> = found.files.iter().map(|file| file.kind.clone()).collect();
                    let shas: Vec<Option<String>> = found.files.iter().map(|file| file.sha.clone()).collect();
                    let sizes = found
                        .files
                        .iter()
                        .map(|file| file.size.map(as_i64).transpose())
                        .collect::<Result<Vec<Option<i64>>, _>>()?;
                    sqlx::query(
                        "INSERT INTO nv_code_scan_files(scan_id, workspace_id, path, kind, blob_sha, size)
                         SELECT $1::uuid, $2::uuid, listed.path, listed.kind, listed.sha, listed.size
                           FROM unnest($3::text[], $4::text[], $5::text[], $6::int8[]) AS listed(path, kind, sha, size)
                         ON CONFLICT (scan_id, path) DO NOTHING",
                    )
                    .bind(&id)
                    .bind(&step.workspace_id)
                    .bind(&paths)
                    .bind(&kinds)
                    .bind(&shas)
                    .bind(&sizes)
                    .execute(&mut *c)
                    .await?;
                    sqlx::query("UPDATE nv_code_scans SET listed_at = now(), tree_truncated = $2 WHERE scan_id = $1::uuid AND listed_at IS NULL")
                        .bind(&id)
                        .bind(found.truncated)
                        .execute(&mut *c)
                        .await?;
                    audit_step(c, &step, "record", "tree_listed", &k).await?;
                }
                let rows = sqlx::query("SELECT path, kind, blob_sha, size FROM nv_code_scan_files WHERE scan_id = $1::uuid ORDER BY path")
                    .bind(&id)
                    .fetch_all(&mut *c)
                    .await?;
                let mut files = Vec::with_capacity(rows.len());
                for row in &rows {
                    files.push(TreeFile {
                        path: row.try_get("path")?,
                        kind: row.try_get("kind")?,
                        sha: row.try_get("blob_sha")?,
                        size: row
                            .try_get::<Option<i64>, _>("size")?
                            .map(u64::try_from)
                            .transpose()
                            .map_err(|_| sqlx::Error::Decode("a size".into()))?,
                    });
                }
                let truncated: bool = sqlx::query_scalar("SELECT COALESCE(tree_truncated, false) FROM nv_code_scans WHERE scan_id = $1::uuid")
                    .bind(&id)
                    .fetch_one(&mut *c)
                    .await?;
                Ok(Ok((step, verdict, Some(Listing { files, truncated }))))
            })
        })
        .await
    }

    /// A read of a blob reserved for a worker's step, judged first: only one
    /// the recorded tree lists, and only within the scan's budget, charged by
    /// its listed size before GitHub is asked; the charge stands whatever the
    /// answer. A blob outside the tree, or past the budget, ends the scan.
    /// Nothing is released here: see [`AssetStore::release_blob`].
    ///
    /// # Errors
    ///
    /// Any [`StoreError`].
    #[allow(clippy::too_many_arguments)]
    pub async fn reserve_blob<J>(
        &self,
        scan_id: &str,
        lease_token: &str,
        renew_seconds: u32,
        blob_sha: &str,
        file_limit: u64,
        judge: J,
        correlation: &str,
    ) -> Outcome<(Step, Verdict, Option<Reserve>)>
    where
        J: FnOnce(&Step) -> Verdict + Send + 'static,
    {
        let (id, lease, k, sha) = (
            scan_id.to_owned(),
            digest(lease_token),
            correlation.to_owned(),
            blob_sha.to_owned(),
        );
        self.transact(Scope::System, move |c| {
            Box::pin(async move {
                let Some(step) = held(c, &id, &lease).await? else {
                    return Ok(Err(Refused::Unknown));
                };
                advance(c, &id, "reading", None).await?;
                let mut verdict = judge(&step);
                if verdict == Verdict::Go {
                    let file: Option<(i64, bool)> = sqlx::query_as(
                        "SELECT size, served FROM nv_code_scan_files WHERE scan_id = $1::uuid AND kind = 'blob' AND blob_sha = $2 LIMIT 1",
                    )
                    .bind(&id)
                    .bind(&sha)
                    .fetch_optional(&mut *c)
                    .await?;
                    let Some((size, served)) = file else {
                        verdict = Verdict::Stop(Ending::Failed, "outside_tree");
                        end(c, &id, Ending::Failed, "outside_tree", &k).await?;
                        audit_step(c, &step, "deny", "outside_tree", &k).await?;
                        return Ok(Ok((step, verdict, None)));
                    };
                    let size = u64::try_from(size).map_err(|_| sqlx::Error::Decode("a size".into()))?;
                    renew(c, &id, renew_seconds).await?;
                    if size > file_limit {
                        sqlx::query("UPDATE nv_code_scan_files SET withheld = true WHERE scan_id = $1::uuid AND kind = 'blob' AND blob_sha = $2")
                            .bind(&id)
                            .bind(&sha)
                            .execute(&mut *c)
                            .await?;
                        return Ok(Ok((step, verdict, Some(Reserve::TooLarge))));
                    }
                    let files = step.served.reserved_files.saturating_add(u64::from(!served));
                    let bytes = step.served.reserved_bytes.saturating_add(size);
                    if files > u64::from(step.budget.files) || bytes > step.budget.bytes {
                        verdict = Verdict::Stop(Ending::Failed, "budget_exceeded");
                        end(c, &id, Ending::Failed, "budget_exceeded", &k).await?;
                        audit_step(c, &step, "deny", "budget_exceeded", &k).await?;
                        return Ok(Ok((step, verdict, None)));
                    }
                    sqlx::query("UPDATE nv_code_scan_files SET served = true WHERE scan_id = $1::uuid AND kind = 'blob' AND blob_sha = $2")
                        .bind(&id)
                        .bind(&sha)
                        .execute(&mut *c)
                        .await?;
                    sqlx::query("UPDATE nv_code_scans SET files_served = $2, bytes_served = $3 WHERE scan_id = $1::uuid")
                        .bind(&id)
                        .bind(as_i64(files)?)
                        .bind(as_i64(bytes)?)
                        .execute(&mut *c)
                        .await?;
                    return Ok(Ok((step, verdict, Some(Reserve::Granted))));
                }
                if let Verdict::Stop(ending, reason) = verdict {
                    end(c, &id, ending, reason, &k).await?;
                    audit_step(c, &step, "deny", reason, &k).await?;
                }
                Ok(Ok((step, verdict, None)))
            })
        })
        .await
    }

    /// What GitHub answered for a reserved blob, recorded after the answer
    /// and before the worker is given anything: the step is held and judged
    /// again (lease, authority, standing, cancellation, time), and text of
    /// the blob's listed size is released only if it still may be. The
    /// commit of this transaction is the broker's release point: the control
    /// plane sends the text after it, and only when this answers `true`. It
    /// cannot know that the worker received what it sent; it knows what it
    /// released and to which lease. No transaction is open while GitHub is
    /// asked. A blob this scan never reserved ends the scan.
    ///
    /// # Errors
    ///
    /// Any [`StoreError`].
    #[allow(clippy::too_many_arguments)]
    pub async fn release_blob<J>(
        &self,
        scan_id: &str,
        lease_token: &str,
        renew_seconds: u32,
        blob_sha: &str,
        delivered: Delivered,
        judge: J,
        correlation: &str,
    ) -> Outcome<(Step, Verdict, bool)>
    where
        J: FnOnce(&Step) -> Verdict + Send + 'static,
    {
        let (id, lease, k, sha) = (
            scan_id.to_owned(),
            digest(lease_token),
            correlation.to_owned(),
            blob_sha.to_owned(),
        );
        self.transact(Scope::System, move |c| {
            Box::pin(async move {
                let Some(step) = held(c, &id, &lease).await? else {
                    return Ok(Err(Refused::Unknown));
                };
                advance(c, &id, "reading", None).await?;
                let verdict = judge(&step);
                if let Verdict::Stop(ending, reason) = verdict {
                    end(c, &id, ending, reason, &k).await?;
                    audit_step(c, &step, "deny", reason, &k).await?;
                    return Ok(Ok((step, verdict, false)));
                }
                // Released in this attempt already: the same blob again (another
                // path with its content, or read twice) is not another file.
                let file: Option<(i64, bool)> = sqlx::query_as(
                    "SELECT f.size, f.delivery IS NOT DISTINCT FROM 'released' AND f.released_attempt IS NOT DISTINCT FROM s.attempts
                       FROM nv_code_scan_files f JOIN nv_code_scans s ON s.scan_id = f.scan_id
                      WHERE f.scan_id = $1::uuid AND f.kind = 'blob' AND f.blob_sha = $2 AND f.served LIMIT 1",
                )
                .bind(&id)
                .bind(&sha)
                .fetch_optional(&mut *c)
                .await?;
                let Some((size, already)) = file else {
                    end(c, &id, Ending::Failed, "release_unreserved", &k).await?;
                    audit_step(c, &step, "deny", "release_unreserved", &k).await?;
                    return Ok(Ok((step, Verdict::Stop(Ending::Failed, "release_unreserved"), false)));
                };
                let size = u64::try_from(size).map_err(|_| sqlx::Error::Decode("a size".into()))?;
                // Text of another size than its listing is not the blob listed.
                let outcome = match delivered {
                    Delivered::Text(bytes, _) if bytes != size => "unavailable",
                    other => other.outcome(),
                };
                let lines = match delivered {
                    Delivered::Text(_, lines) => Some(i32::try_from(lines.max(1)).unwrap_or(i32::MAX)),
                    _ => None,
                };
                // A release of this attempt stands against a later failure in it;
                // one of an earlier attempt does not.
                sqlx::query(
                    "UPDATE nv_code_scan_files f
                        SET delivery = CASE WHEN $4 THEN 'released' ELSE $3 END,
                            released_attempt = CASE WHEN $4 OR $3 = 'released' THEN s.attempts END,
                            lines = CASE WHEN $4 THEN f.lines WHEN $3 = 'released' THEN $5 END
                       FROM nv_code_scans s
                      WHERE s.scan_id = f.scan_id AND f.scan_id = $1::uuid AND f.kind = 'blob' AND f.blob_sha = $2",
                )
                .bind(&id)
                .bind(&sha)
                .bind(outcome)
                .bind(already)
                .bind(lines)
                .execute(&mut *c)
                .await?;
                renew(c, &id, renew_seconds).await?;
                let released = outcome == "released";
                if released {
                    sqlx::query(
                        "UPDATE nv_code_scans SET files_released = files_released + $2, bytes_released = bytes_released + $3
                          WHERE scan_id = $1::uuid",
                    )
                    .bind(&id)
                    .bind(i32::from(!already))
                    .bind(as_i64(size)?)
                    .execute(&mut *c)
                    .await?;
                } else {
                    let reason = if matches!(delivered, Delivered::Text(..)) { "size_mismatch" } else { outcome };
                    audit_step(c, &step, "record", reason, &k).await?;
                }
                Ok(Ok((step, verdict, released)))
            })
        })
        .await
    }
}

impl AssetStore {
    /// Reads of many blobs reserved in one step, as [`AssetStore::reserve_blob`]
    /// reserves one: the step held and judged once, then every blob asked
    /// for, in one transaction, so the scan's row is locked once for the
    /// batch. A batch is judged whole, before anything of it is written: one
    /// blob the recorded tree does not list, or a batch that would take the
    /// scan past its budget, ends the scan as the single read would at that
    /// blob, and nothing of the batch is reserved or charged. Granted blobs
    /// whose listed sizes come to more than `batch_bytes` are not reserved
    /// ([`Batch::TooMuch`]) and the scan goes on. Otherwise each is answered
    /// as its own request would be, in the order asked, and charged the same:
    /// a blob not reserved before counts once against the files, and every
    /// grant's listed size against the bytes. The caller names each blob
    /// once.
    ///
    /// # Errors
    ///
    /// Any [`StoreError`].
    #[allow(clippy::too_many_arguments)]
    pub async fn reserve_blobs<J>(
        &self,
        scan_id: &str,
        lease_token: &str,
        renew_seconds: u32,
        blob_shas: &[String],
        file_limit: u64,
        batch_bytes: u64,
        judge: J,
        correlation: &str,
    ) -> Outcome<(Step, Verdict, Option<Batch>)>
    where
        J: FnOnce(&Step) -> Verdict + Send + 'static,
    {
        let (id, lease, k, shas) = (
            scan_id.to_owned(),
            digest(lease_token),
            correlation.to_owned(),
            blob_shas.to_vec(),
        );
        self.transact(Scope::System, move |c| {
            Box::pin(async move {
                let Some(step) = held(c, &id, &lease).await? else {
                    return Ok(Err(Refused::Unknown));
                };
                advance(c, &id, "reading", None).await?;
                let verdict = judge(&step);
                if let Verdict::Stop(ending, reason) = verdict {
                    end(c, &id, ending, reason, &k).await?;
                    audit_step(c, &step, "deny", reason, &k).await?;
                    return Ok(Ok((step, verdict, None)));
                }
                let listed: Vec<(String, i64, bool)> = sqlx::query_as(
                    "SELECT DISTINCT ON (blob_sha) blob_sha, size, served FROM nv_code_scan_files
                      WHERE scan_id = $1::uuid AND kind = 'blob' AND blob_sha = ANY($2::text[]) ORDER BY blob_sha",
                )
                .bind(&id)
                .bind(&shas)
                .fetch_all(&mut *c)
                .await?;
                let mut files = step.served.reserved_files;
                let mut bytes = step.served.reserved_bytes;
                let mut carried = 0_u64;
                let (mut answers, mut granted, mut withheld) = (Vec::new(), Vec::new(), Vec::new());
                for sha in &shas {
                    let Some((_, size, served)) = listed.iter().find(|(listed, ..)| listed == sha) else {
                        let verdict = Verdict::Stop(Ending::Failed, "outside_tree");
                        end(c, &id, Ending::Failed, "outside_tree", &k).await?;
                        audit_step(c, &step, "deny", "outside_tree", &k).await?;
                        return Ok(Ok((step, verdict, None)));
                    };
                    let size = u64::try_from(*size).map_err(|_| sqlx::Error::Decode("a size".into()))?;
                    if size > file_limit {
                        withheld.push(sha.clone());
                        answers.push(Reserve::TooLarge);
                        continue;
                    }
                    files = files.saturating_add(u64::from(!served));
                    bytes = bytes.saturating_add(size);
                    carried = carried.saturating_add(size);
                    granted.push(sha.clone());
                    answers.push(Reserve::Granted);
                }
                // The charges only grow along the batch: past the budget at its
                // end is past it at some blob of it.
                if files > u64::from(step.budget.files) || bytes > step.budget.bytes {
                    let verdict = Verdict::Stop(Ending::Failed, "budget_exceeded");
                    end(c, &id, Ending::Failed, "budget_exceeded", &k).await?;
                    audit_step(c, &step, "deny", "budget_exceeded", &k).await?;
                    return Ok(Ok((step, verdict, None)));
                }
                if carried > batch_bytes {
                    return Ok(Ok((step, Verdict::Go, Some(Batch::TooMuch))));
                }
                renew(c, &id, renew_seconds).await?;
                for (column, chosen) in [("withheld", &withheld), ("served", &granted)] {
                    sqlx::query(sqlx::AssertSqlSafe(format!(
                        "UPDATE nv_code_scan_files SET {column} = true WHERE scan_id = $1::uuid AND kind = 'blob' AND blob_sha = ANY($2::text[])"
                    )))
                    .bind(&id)
                    .bind(chosen)
                    .execute(&mut *c)
                    .await?;
                }
                sqlx::query("UPDATE nv_code_scans SET files_served = $2, bytes_served = $3 WHERE scan_id = $1::uuid")
                    .bind(&id)
                    .bind(as_i64(files)?)
                    .bind(as_i64(bytes)?)
                    .execute(&mut *c)
                    .await?;
                Ok(Ok((step, Verdict::Go, Some(Batch::Reserved(answers)))))
            })
        })
        .await
    }

    /// What GitHub answered for a batch of reserved blobs, recorded as
    /// [`AssetStore::release_blob`] records one: the step held and judged
    /// again once, then every answer, in one transaction whose commit
    /// releases the texts it says `true` for, in the order given. A blob of
    /// the batch this scan never reserved ends the scan, and nothing of the
    /// batch is released. Each blob once.
    ///
    /// # Errors
    ///
    /// Any [`StoreError`].
    pub async fn release_blobs<J>(
        &self,
        scan_id: &str,
        lease_token: &str,
        renew_seconds: u32,
        delivered: &[(String, Delivered)],
        judge: J,
        correlation: &str,
    ) -> Outcome<(Step, Verdict, Vec<bool>)>
    where
        J: FnOnce(&Step) -> Verdict + Send + 'static,
    {
        let (id, lease, k, delivered) = (
            scan_id.to_owned(),
            digest(lease_token),
            correlation.to_owned(),
            delivered.to_vec(),
        );
        self.transact(Scope::System, move |c| {
            Box::pin(async move {
                let Some(step) = held(c, &id, &lease).await? else {
                    return Ok(Err(Refused::Unknown));
                };
                advance(c, &id, "reading", None).await?;
                let verdict = judge(&step);
                if let Verdict::Stop(ending, reason) = verdict {
                    end(c, &id, ending, reason, &k).await?;
                    audit_step(c, &step, "deny", reason, &k).await?;
                    return Ok(Ok((step, verdict, Vec::new())));
                }
                let shas: Vec<String> = delivered.iter().map(|(sha, _)| sha.clone()).collect();
                // Released in this attempt already: the same blob again is not another file.
                let reserved: Vec<(String, i64, bool)> = sqlx::query_as(
                    "SELECT DISTINCT ON (f.blob_sha) f.blob_sha, f.size,
                            f.delivery IS NOT DISTINCT FROM 'released' AND f.released_attempt IS NOT DISTINCT FROM s.attempts
                       FROM nv_code_scan_files f JOIN nv_code_scans s ON s.scan_id = f.scan_id
                      WHERE f.scan_id = $1::uuid AND f.kind = 'blob' AND f.blob_sha = ANY($2::text[]) AND f.served
                      ORDER BY f.blob_sha",
                )
                .bind(&id)
                .bind(&shas)
                .fetch_all(&mut *c)
                .await?;
                let mut answered = Vec::with_capacity(delivered.len());
                for (sha, delivery) in &delivered {
                    let Some((_, size, already)) = reserved.iter().find(|(reserved, ..)| reserved == sha) else {
                        end(c, &id, Ending::Failed, "release_unreserved", &k).await?;
                        audit_step(c, &step, "deny", "release_unreserved", &k).await?;
                        return Ok(Ok((step, Verdict::Stop(Ending::Failed, "release_unreserved"), Vec::new())));
                    };
                    let size = u64::try_from(*size).map_err(|_| sqlx::Error::Decode("a size".into()))?;
                    // Text of another size than its listing is not the blob listed.
                    let outcome = match *delivery {
                        Delivered::Text(bytes, _) if bytes != size => "unavailable",
                        other => other.outcome(),
                    };
                    let lines = match *delivery {
                        Delivered::Text(_, lines) => Some(i32::try_from(lines.max(1)).unwrap_or(i32::MAX)),
                        _ => None,
                    };
                    answered.push((sha.clone(), size, *already, outcome, lines, matches!(delivery, Delivered::Text(..))));
                }
                // A release of this attempt stands against a later failure in it;
                // one of an earlier attempt does not.
                sqlx::query(
                    "UPDATE nv_code_scan_files f
                        SET delivery = CASE WHEN d.already THEN 'released' ELSE d.outcome END,
                            released_attempt = CASE WHEN d.already OR d.outcome = 'released' THEN s.attempts END,
                            lines = CASE WHEN d.already THEN f.lines WHEN d.outcome = 'released' THEN d.lines END
                       FROM nv_code_scans s, unnest($2::text[], $3::text[], $4::bool[], $5::int4[]) AS d(sha, outcome, already, lines)
                      WHERE s.scan_id = f.scan_id AND f.scan_id = $1::uuid AND f.kind = 'blob' AND f.blob_sha = d.sha",
                )
                .bind(&id)
                .bind(answered.iter().map(|one| one.0.clone()).collect::<Vec<_>>())
                .bind(answered.iter().map(|one| one.3).collect::<Vec<_>>())
                .bind(answered.iter().map(|one| one.2).collect::<Vec<_>>())
                .bind(answered.iter().map(|one| one.4).collect::<Vec<_>>())
                .execute(&mut *c)
                .await?;
                renew(c, &id, renew_seconds).await?;
                let (mut files, mut bytes) = (0_i32, 0_u64);
                for (_, size, already, outcome, _, text) in &answered {
                    if *outcome == "released" {
                        files = files.saturating_add(i32::from(!already));
                        bytes = bytes.saturating_add(*size);
                    } else {
                        let reason = if *text { "size_mismatch" } else { outcome };
                        audit_step(c, &step, "record", reason, &k).await?;
                    }
                }
                sqlx::query(
                    "UPDATE nv_code_scans SET files_released = files_released + $2, bytes_released = bytes_released + $3
                      WHERE scan_id = $1::uuid",
                )
                .bind(&id)
                .bind(files)
                .bind(as_i64(bytes)?)
                .execute(&mut *c)
                .await?;
                Ok(Ok((step, Verdict::Go, answered.iter().map(|one| one.3 == "released").collect())))
            })
        })
        .await
    }
}

/// The lease from now, by the clock: not from when the transaction began.
pub(crate) async fn renew(
    c: &mut sqlx::PgConnection,
    scan_id: &str,
    seconds: u32,
) -> Result<(), sqlx::Error> {
    sqlx::query("UPDATE nv_code_scans SET lease_expires_at = clock_timestamp() + make_interval(secs => $2) WHERE scan_id = $1::uuid")
        .bind(scan_id)
        .bind(f64::from(seconds.clamp(5, 300)))
        .execute(&mut *c)
        .await?;
    Ok(())
}

/// Ends a scan a worker gave up on (its own failure, a cancellation it saw).
impl AssetStore {
    /// # Errors
    ///
    /// Any [`StoreError`].
    pub async fn end_scan(
        &self,
        scan_id: &str,
        lease_token: &str,
        ending: Ending,
        reason: &'static str,
        correlation: &str,
    ) -> Outcome<()> {
        let (id, lease, k) = (
            scan_id.to_owned(),
            digest(lease_token),
            correlation.to_owned(),
        );
        self.transact(Scope::System, move |c| {
            Box::pin(async move {
                let Some(step) = held(c, &id, &lease).await? else {
                    return Ok(Err(Refused::Unknown));
                };
                end(c, &id, ending, reason, &k).await?;
                audit_step(c, &step, "record", reason, &k).await?;
                Ok(Ok(()))
            })
        })
        .await
    }
}
