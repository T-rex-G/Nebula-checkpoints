//! A workspace's sites (NX-6 continuation, mission §6, migrations 048 and
//! 050): the domains and hosts it registers with no provider, the challenges
//! that prove control of one, the monitoring policy its owner approves, and
//! the observations admitted under that policy.
//!
//! The decisions are `nv_authority::site`'s; this module reads the facts they
//! rest on in the transaction that acts on them. Every operation locks the
//! site's row first, so registration, a challenge, a verification, a policy
//! change, a removal, an admission and a recorded result on one site happen
//! one after another: a revocation that commits before an admission is seen
//! by it, and one that commits after it moves the epoch the admission
//! recorded, so its result is refused as stale when it comes back.
//!
//! A read of a site is three steps, and no transaction spans the network:
//! reserved or admitted ([`AssetStore::reserve_verification`],
//! [`AssetStore::admit_observation`]), made by the plane, then settled or
//! recorded ([`AssetStore::verify_site`], [`AssetStore::record_observation`]).
//! The first step commits before anything is sent, so a read that was made is
//! counted whatever becomes of its answer.
//!
//! An owner's operation runs in the owner scope, held to an active owner of
//! the workspace when it starts and again before it commits
//! ([`Scope::Owner`]). The plane's own steps run in the system scope, each
//! for a named principal whose standing it reads under the lock a suspension
//! or a removal takes (040): authority that ended before the step gets a
//! refusal, audited with who asked, and nothing of what was read is kept.
//!
//! Lock order: the counting of reads (an advisory lock, where a step counts
//! them), the site, the workspace's changes (another, where a step counts
//! those), its challenge or observation, the principal's standing.
//! The database's clock is read once the last of them is held, in a statement
//! of its own, and that one instant is what a step judges and writes by: the
//! transaction's start is older than whatever it waited for.
//!
//! Every decision is a row of `nv_asset_audit` with the stage `site`, written
//! in the transaction that makes it, naming the observation it concerns. A
//! refused verification and a refused admission are kept, with their audit
//! row; a refusal that changes nothing (an unknown or used ticket, a read
//! already under way, a target, method or terms out of bounds) leaves nothing.
//!
//! Tokens never reach the database: the plane draws each one from its secure
//! random source (`nv_github::codec::random_value(32)`), the store keeps its
//! SHA-256, and a challenge's token goes back to the owner once, in its
//! instructions.
//!
//! A policy whose owner said so is also read on its own ([`schedule`],
//! migration 055), by the same admission; and an operator's suspension stops
//! every read it covers at the next one ([`SUSPENDED`]).
//!
//! A site as its owner reads it carries the latest successful observation of
//! each class, the findings they show ([`crate::site_findings`], ADR-118:
//! derived on read, never stored), and for each class whether that is what
//! the site shows now, or why not, with the latest attempt and when the next
//! read is due. An observation admitted but never recorded (the plane's
//! record failed, or its request was cut) is ended `unavailable` by the next
//! admission on its site once it is [`ABANDONED_SECONDS`] old, and read back
//! as abandoned. Past [`HISTORY_DAYS`] what no view needs is deleted.

use nv_authority::clock::rfc3339_text;
use nv_authority::session::Instant;
use nv_authority::site::{
    self, Admission, Challenge, Class, Evidence, Evidenced, Instructions, LivePolicy, Method,
    Policy, Reading, Refusal, SiteKind, SiteState, Terms, Verdict,
};
use serde::{Deserialize, Serialize};
use sqlx::Row;
use sqlx::postgres::PgRow;

use crate::StoreError;
use crate::activity::Cursor;
use crate::assets::{AssetStore, Outcome, Refused, Scope, audit, micros_of};
use crate::scans::standing;
use crate::site_findings::{self, SiteFinding, Unjudged};

mod schedule;
mod totals;

pub use schedule::{Due, Look, Renewal};
pub use totals::{Shown, Totals};

/// The stage every site decision is audited under.
pub const STAGE: &str = "site";

/// The largest observation result kept, as compact JSON. PostgreSQL's text
/// of a `jsonb` value adds a space after each `:` and `,`, so this leaves
/// room under 048's bound of 16 KiB on that text.
pub const MAX_RESULT_BYTES: usize = 8_192;

/// How old an observation still `admitted` is before the next admission on
/// its site ends it `unavailable`: longer than the plane lets any request run
/// (10 s, the probe's 5 s inside), so none whose request may still record it is ended.
pub const ABANDONED_SECONDS: u32 = 120;

/// How long a read is taken to be under way when nothing answered it: longer
/// than the plane lets any request run, so a read still being made is never
/// made twice, and short enough that one that died does not hold its name.
pub const UNDER_WAY_SECONDS: u32 = 30;

/// How long an observation, a used challenge and a removed site are kept,
/// save what a live site's view still shows.
pub const HISTORY_DAYS: u32 = 90;

/// The most observations one page of a site's history returns.
pub const MAX_HISTORY: i64 = 50;

/// The most rows of each kind one step deletes past their retention.
const DELETED: u32 = 100;

const TIME: &str = "'YYYY-MM-DD\"T\"HH24:MI:SS\"Z\"'";

/// The passive classes, in the order a site's checks are listed.
const CLASSES: [Class; 3] = [
    Class::TlsCertificate,
    Class::DnsEmailPolicy,
    Class::SecurityHeaders,
];

/// The instant of the statement's `at`-th parameter, in microseconds since
/// the Unix epoch: what [`clock`] read.
fn instant(at: usize) -> String {
    format!("('epoch'::timestamptz + ${at}::int8 * interval '1 microsecond')")
}

/// The database's clock as it is now. A statement of its own, after the last
/// lock is held: read with the row a statement waits for, it may be older.
async fn clock(c: &mut sqlx::PgConnection) -> Result<Instant, sqlx::Error> {
    sqlx::query_scalar("SELECT (extract(epoch FROM clock_timestamp()) * 1000000)::int8")
        .fetch_one(&mut *c)
        .await
        .map(Instant::from_micros)
}

/// A site as its workspace's owner reads it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SiteView {
    pub asset_id: String,
    /// `domain` or `host`.
    pub kind: String,
    pub target: String,
    /// `pending`, `verified`, `expired` (verified once, the proof past its
    /// seven days) or `removed`.
    pub state: String,
    pub verified_method: Option<String>,
    /// When control was last seen: proven, or found still published.
    pub verified_at: Option<String>,
    pub verified_until: Option<String>,
    /// When its owner proved it: a renewal does not move this.
    pub proven_at: Option<String>,
    /// Moves on every verification, policy revocation and removal.
    pub epoch: i64,
    pub registered_at: String,
    /// The policy that is not revoked, if any (it may have expired).
    pub policy: Option<PolicyView>,
    /// The latest successful observation of each class, by class; none for a
    /// removed site. Whether each is what the site shows now is `checks`'s
    /// to say: a proof past its seven days keeps its last facts.
    pub observations: Vec<ObservationView>,
    /// What those observations show now: high first, then by rule.
    pub findings: Vec<SiteFinding>,
    /// What of those observations no rule could judge.
    pub unjudged: Vec<Unjudged>,
    /// Each class the policy allows, or that was ever tried.
    pub checks: Vec<CheckView>,
    /// The challenge still open, if any: its method and end, never its value.
    pub challenge: Option<OpenView>,
    /// Whether the deployment's operator has suspended reads of it.
    pub suspended: bool,
    /// What the deployment reads of it: `control_proof` and the classes. The
    /// plane's to say, which knows; the store leaves it empty.
    pub reads: Vec<&'static str>,
}

/// A challenge still open to be read, as the site's view says it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct OpenView {
    /// `dns_txt` or `https_well_known`.
    pub method: String,
    pub expires_at: String,
}

/// The latest successful observation of one class, as kept.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ObservationView {
    pub observation_id: String,
    /// `tls_certificate`, `dns_email_policy` or `security_headers`.
    pub class: String,
    /// The policy it was admitted under.
    pub policy_id: String,
    /// The site's epoch when it was admitted.
    pub epoch: i64,
    pub observed_at: String,
    /// The bounded object the probe kept.
    pub result: serde_json::Value,
}

/// Where one class of a site stands: whether its latest successful
/// observation is what the site shows now, the latest attempt, and the next.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CheckView {
    pub class: String,
    /// Whether the latest successful observation is what the site shows now.
    pub current: bool,
    /// Why it is not (`nv_authority::site::NotCurrent`).
    pub reason: Option<&'static str>,
    /// Whether a read would be admitted now.
    pub due: bool,
    /// When a read is next admitted, if time alone admits it.
    pub next_due: Option<String>,
    pub last_attempt: Option<AttemptView>,
}

/// One attempt to read a class, whatever came of it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AttemptView {
    pub observation_id: String,
    /// `recorded`, `unavailable` (the site could not be read), `stale` (its
    /// authority ended meanwhile, so the result was refused), `abandoned`
    /// (nothing recorded it) or `under_way`.
    pub state: String,
    /// Made on the policy's schedule, not because its owner asked just then.
    pub scheduled: bool,
    pub admitted_at: String,
    /// When its result came back. None for one under way or abandoned.
    pub ended_at: Option<String>,
}

/// A site's monitoring policy.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PolicyView {
    pub policy_id: String,
    pub classes: Vec<String>,
    pub interval_seconds: i32,
    pub daily_budget: i32,
    /// Whether each class is also read on its own once its interval has passed.
    pub scheduled: bool,
    pub approved_at: String,
    pub expires_at: String,
    pub expired: bool,
}

/// One past attempt with what it kept, as a site's history shows it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PastView {
    #[serde(flatten)]
    pub attempt: AttemptView,
    pub class: String,
    pub policy_id: String,
    pub epoch: i64,
    pub result: Option<serde_json::Value>,
    /// What it showed when it was made, by the rules as they are now.
    pub findings: Vec<SiteFinding>,
    pub unjudged: Vec<Unjudged>,
}

/// A page of a site's history of one class, newest first.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct History {
    pub observations: Vec<PastView>,
    /// Where the next, older page starts, while one remains.
    pub next_cursor: Option<String>,
}

/// A challenge just issued. Its instructions carry the token, which is kept
/// nowhere: hand them to the owner once and do not log them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Issued {
    pub challenge_id: String,
    pub method: Method,
    pub expires_at: String,
    pub instructions: Instructions,
}

/// One read of a site's open challenge, reserved and counted: where it is
/// made, never the token.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OpenChallenge {
    pub challenge_id: String,
    pub method: Method,
    /// The exact target it was issued for.
    pub target: String,
    /// Which of the challenge's reads this is: what settles it.
    pub read: i32,
}

/// What asking to read a site's challenge came to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Reservation {
    /// One read may be made, now, and settled by [`AssetStore::verify_site`].
    Read(OpenChallenge),
    /// The site has no challenge open that this principal asked for.
    NoChallenge,
    /// The challenge ended without another read.
    Ended(Verdict),
}

/// An observation admitted: what the plane may read, and under which epoch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ticket {
    pub observation_id: String,
    pub class: Class,
    /// The site's exact canonical target: the only one the observation may reach.
    pub target: String,
    pub epoch: i64,
}

/// What an admitted observation came back with.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Observed {
    /// The bounded result, a JSON object of at most [`MAX_RESULT_BYTES`].
    Recorded(serde_json::Value),
    /// Nothing could be read.
    Unavailable,
}

/// What an attempt came to, from its row `o` at `{AT}`. One the sweep ended
/// is told from one that came back by when it ended: no request lives that long.
const ATTEMPT: &str = "CASE WHEN o.state = 'admitted' AND o.admitted_at >= {AT} - {ABANDONED} THEN 'under_way'
            WHEN o.state = 'admitted' OR (o.state = 'unavailable' AND o.observed_at > o.admitted_at + {ABANDONED}) THEN 'abandoned'
            ELSE o.state END";

/// The site with its live policy, its open challenge (one at most: 048's
/// partial unique index) and, unless it is removed, the latest successful
/// observation and the latest attempt of each class (JSON arrays, or NULL
/// for none) and when each observation of its name was admitted in the last
/// day, as one row.
const VIEW: &str = "SELECT s.asset_id::text AS asset_id, s.kind, s.target, s.state,
       CASE WHEN s.state = 'verified' AND s.verified_until <= {AT} THEN 'expired' ELSE s.state END AS shown_state,
       s.verified_method,
       to_char(s.verified_at AT TIME ZONE 'UTC', {TIME}) AS verified_at,
       to_char(s.verified_until AT TIME ZONE 'UTC', {TIME}) AS verified_until,
       to_char(s.proven_at AT TIME ZONE 'UTC', {TIME}) AS proven_at,
       (extract(epoch FROM s.verified_until) * 1000000)::int8 AS until_micros,
       s.epoch::int8 AS epoch,
       to_char(s.registered_at AT TIME ZONE 'UTC', {TIME}) AS registered_at,
       {SUSPENDED} AS suspended,
       p.policy_id::text AS policy_id, p.classes, p.interval_seconds, p.daily_budget, p.scheduled, p.approved_by::text AS approved_by,
       to_char(p.approved_at AT TIME ZONE 'UTC', {TIME}) AS policy_approved_at,
       to_char(p.expires_at AT TIME ZONE 'UTC', {TIME}) AS policy_expires_at,
       (extract(epoch FROM p.expires_at) * 1000000)::int8 AS expires_micros,
       p.expires_at <= {AT} AS policy_expired,
       h.method AS challenge_method,
       to_char(h.expires_at AT TIME ZONE 'UTC', {TIME}) AS challenge_expires_at,
       latest.observations, tried.attempts, day.admitted AS day_micros,
       (extract(epoch FROM {AT}) * 1000000)::int8 AS now_micros
  FROM nv_asset_sites s
  LEFT JOIN nv_asset_site_policies p
         ON p.asset_id = s.asset_id AND p.workspace_id = s.workspace_id AND p.revoked_at IS NULL
  LEFT JOIN nv_asset_site_challenges h
         ON h.asset_id = s.asset_id AND h.workspace_id = s.workspace_id AND h.consumed_at IS NULL
            AND h.expires_at > {AT} AND s.state <> 'removed'
  LEFT JOIN LATERAL (
       SELECT jsonb_agg(jsonb_build_object('class', k.class, 'observationId', l.observation_id, 'policyId', l.policy_id,
                                           'epoch', l.epoch, 'result', l.result,
                                           'observedAt', to_char(l.observed_at AT TIME ZONE 'UTC', {TIME}),
                                           'observedMicros', (extract(epoch FROM l.observed_at) * 1000000)::int8)
                        ORDER BY k.class)::text AS observations
         FROM unnest({CLASSES}) k(class)
         JOIN LATERAL (SELECT o.* FROM nv_asset_site_observations o
                        WHERE o.workspace_id = s.workspace_id AND o.asset_id = s.asset_id AND o.class = k.class
                          AND o.state = 'recorded'
                        ORDER BY o.admitted_at DESC LIMIT 1) l ON true
        WHERE s.state <> 'removed') latest ON true
  LEFT JOIN LATERAL (
       SELECT jsonb_agg(jsonb_build_object('class', k.class, 'observationId', t.observation_id, 'state', t.shown,
                                           'scheduled', t.scheduled,
                                           'admittedAt', to_char(t.admitted_at AT TIME ZONE 'UTC', {TIME}),
                                           'admittedMicros', (extract(epoch FROM t.admitted_at) * 1000000)::int8,
                                           'endedAt', CASE WHEN t.shown <> 'abandoned'
                                                           THEN to_char(t.observed_at AT TIME ZONE 'UTC', {TIME}) END)
                        ORDER BY k.class)::text AS attempts
         FROM unnest({CLASSES}) k(class)
         JOIN LATERAL (SELECT o.*, {ATTEMPT} AS shown FROM nv_asset_site_observations o
                        WHERE o.workspace_id = s.workspace_id AND o.asset_id = s.asset_id AND o.class = k.class
                        ORDER BY o.admitted_at DESC LIMIT 1) t ON true
        WHERE s.state <> 'removed') tried ON true
  LEFT JOIN LATERAL ({DAY_OF_NAME}) day ON true
 WHERE s.workspace_id = $1::uuid";

/// When each observation of the site `s`'s name was admitted in the last day,
/// for its workspace, oldest first: what the day's budget is counted over.
/// By the name, removed registrations of it included, so registering it
/// again does not refill the budget.
const DAY_OF_NAME: &str =
    "SELECT array_agg((extract(epoch FROM o.admitted_at) * 1000000)::int8 ORDER BY o.admitted_at) AS admitted
         FROM nv_asset_sites n
         JOIN nv_asset_site_observations o ON o.asset_id = n.asset_id AND o.workspace_id = n.workspace_id
        WHERE n.workspace_id = s.workspace_id AND n.target = s.target
          AND o.class = ANY({CLASSES}) AND o.admitted_at > {AT} - interval '24 hours'";

/// Whether a suspension that is not lifted covers the target in the workspace.
pub(crate) const SUSPENDED: &str =
    "EXISTS (SELECT 1 FROM nv_asset_site_suspensions x WHERE x.lifted_at IS NULL
                AND (x.workspace_id IS NULL OR x.workspace_id = {WORKSPACE}) AND (x.target IS NULL OR x.target = {TARGET}))";

/// `sql` with its named parts, reading the clock as `at`: `now()` in a
/// snapshot, the instant a change judged by otherwise.
pub(crate) fn filled(sql: &str, at: &str) -> sqlx::AssertSqlSafe<String> {
    let classes = CLASSES
        .map(|class| format!("'{}'", class.as_str()))
        .join(", ");
    sqlx::AssertSqlSafe(
        sql.replace("{DAY_OF_NAME}", DAY_OF_NAME)
            .replace("{SUSPENDED}", SUSPENDED)
            .replace("{WORKSPACE}", "s.workspace_id")
            .replace("{TARGET}", "s.target")
            .replace("{ATTEMPT}", ATTEMPT)
            .replace("{TIME}", TIME)
            .replace("{CLASSES}", &format!("ARRAY[{classes}]"))
            .replace(
                "{ABANDONED}",
                &format!("interval '{ABANDONED_SECONDS} seconds'"),
            )
            .replace("{AT}", at),
    )
}

fn view_sql(filter: &str, at: &str) -> sqlx::AssertSqlSafe<String> {
    filled(&format!("{VIEW} {filter}"), at)
}

/// The latest successful observation of a class, as [`VIEW`] builds it.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Latest {
    class: String,
    observation_id: String,
    policy_id: String,
    epoch: i64,
    observed_at: String,
    observed_micros: i64,
    result: serde_json::Value,
}

/// The latest attempt of a class, as [`VIEW`] builds it.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Tried {
    class: String,
    observation_id: String,
    state: String,
    scheduled: bool,
    admitted_at: String,
    admitted_micros: i64,
    ended_at: Option<String>,
}

fn array_of<T: for<'de> Deserialize<'de>>(
    row: &PgRow,
    column: &str,
) -> Result<Vec<T>, sqlx::Error> {
    match row.try_get::<Option<String>, _>(column)? {
        Some(text) => serde_json::from_str(&text).map_err(|_| decode("an observation")),
        None => Ok(Vec::new()),
    }
}

fn day_of(row: &PgRow) -> Result<Vec<Instant>, sqlx::Error> {
    Ok(row
        .try_get::<Option<Vec<i64>>, _>("day_micros")?
        .unwrap_or_default()
        .into_iter()
        .map(Instant::from_micros)
        .collect())
}

/// Each class the policy allows, or that was ever tried, judged on the same
/// facts an admission of it would be.
fn checks_of(
    row: &PgRow,
    target: &str,
    latest: &[Latest],
    tried: &[Tried],
) -> Result<Vec<CheckView>, sqlx::Error> {
    let policy = stored_policy(row)?;
    let day = day_of(row)?;
    let (state, verified_until) = (state_of(row)?, micros_of(row, "until_micros")?);
    let epoch: i64 = row.try_get("epoch")?;
    let now = Instant::from_micros(row.try_get("now_micros")?);
    let suspended: bool = row.try_get("suspended")?;
    Ok(CLASSES
        .into_iter()
        .filter_map(|class| {
            let latest = latest.iter().find(|one| one.class == class.as_str());
            let tried = tried.iter().find(|one| one.class == class.as_str());
            let allowed = policy
                .as_ref()
                .is_some_and(|policy| policy.classes.contains(&class));
            if !allowed && tried.is_none() {
                return None;
            }
            let facts = Admission {
                state,
                verified_until,
                site_target: target,
                target,
                policy: policy.as_ref().map(StoredPolicy::live),
                class,
                last_of_class: tried.map(|one| Instant::from_micros(one.admitted_micros)),
                admitted_in_window: u32::try_from(day.len()).unwrap_or(u32::MAX),
                now,
            };
            // The latest attempt is not the latest success, so it came after.
            let failed_since = tried.is_some_and(|one| {
                matches!(one.state.as_str(), "unavailable" | "stale" | "abandoned")
            });
            let evidenced = latest.map(|one| Evidenced {
                observed_at: Instant::from_micros(one.observed_micros),
                epoch: one.epoch,
                under_live_policy: policy
                    .as_ref()
                    .is_some_and(|policy| policy.policy_id == one.policy_id),
            });
            let judged = site::current(&facts, epoch, evidenced, failed_since);
            let due = !suspended && site::admit(&facts).is_ok();
            Some(CheckView {
                class: class.as_str().to_owned(),
                current: judged.is_ok(),
                reason: judged.err().map(site::NotCurrent::reason),
                due,
                next_due: if due || suspended {
                    None
                } else {
                    site::next_due(&facts, &day).and_then(rfc3339_text)
                },
                last_attempt: tried.map(|one| AttemptView {
                    observation_id: one.observation_id.clone(),
                    state: one.state.clone(),
                    scheduled: one.scheduled,
                    admitted_at: one.admitted_at.clone(),
                    ended_at: one.ended_at.clone(),
                }),
            })
        })
        .collect())
}

fn view_of(row: &PgRow) -> Result<SiteView, sqlx::Error> {
    let policy = match row.try_get::<Option<String>, _>("policy_id")? {
        Some(policy_id) => Some(PolicyView {
            policy_id,
            classes: row.try_get("classes")?,
            interval_seconds: row.try_get("interval_seconds")?,
            daily_budget: row.try_get("daily_budget")?,
            scheduled: row.try_get("scheduled")?,
            approved_at: row.try_get("policy_approved_at")?,
            expires_at: row.try_get("policy_expires_at")?,
            expired: row.try_get("policy_expired")?,
        }),
        None => None,
    };
    let latest: Vec<Latest> = array_of(row, "observations")?;
    let tried: Vec<Tried> = array_of(row, "attempts")?;
    let target: String = row.try_get("target")?;
    let checks = checks_of(row, &target, &latest, &tried)?;
    let observations: Vec<ObservationView> = latest
        .into_iter()
        .map(|one| ObservationView {
            observation_id: one.observation_id,
            class: one.class,
            policy_id: one.policy_id,
            epoch: one.epoch,
            observed_at: one.observed_at,
            result: one.result,
        })
        .collect();
    let now = Instant::from_micros(row.try_get("now_micros")?);
    let findings = site_findings::findings(&target, &observations, now);
    let unjudged = site_findings::unjudged(&observations);
    let challenge = match row.try_get::<Option<String>, _>("challenge_method")? {
        Some(method) => Some(OpenView {
            method,
            expires_at: row.try_get("challenge_expires_at")?,
        }),
        None => None,
    };
    Ok(SiteView {
        asset_id: row.try_get("asset_id")?,
        kind: row.try_get("kind")?,
        target,
        state: row.try_get("shown_state")?,
        verified_method: row.try_get("verified_method")?,
        verified_at: row.try_get("verified_at")?,
        verified_until: row.try_get("verified_until")?,
        proven_at: row.try_get("proven_at")?,
        epoch: row.try_get("epoch")?,
        registered_at: row.try_get("registered_at")?,
        policy,
        observations,
        findings,
        unjudged,
        checks,
        challenge,
        suspended: row.try_get("suspended")?,
        reads: Vec::new(),
    })
}

/// The site as a change that judged by `now` leaves it.
async fn read_view(
    c: &mut sqlx::PgConnection,
    workspace: &str,
    asset: &str,
    now: Instant,
) -> Result<SiteView, sqlx::Error> {
    let row = sqlx::query(view_sql("AND s.asset_id = $2::uuid", &instant(3)))
        .bind(workspace)
        .bind(asset)
        .bind(now.micros())
        .fetch_one(&mut *c)
        .await?;
    view_of(&row)
}

fn decode(what: &str) -> sqlx::Error {
    sqlx::Error::Decode(format!("{what} is one 048 allows").into())
}

/// Takes the turn at counting reads: two that ask at once cannot both find
/// room under a bound, whether it is a workspace's, a name's or the
/// deployment's. shortcut: one turn for them all, held for a few statements;
/// split it by what is counted if admissions ever wait on one another.
pub(crate) async fn count_reads(c: &mut sqlx::PgConnection) -> Result<(), sqlx::Error> {
    sqlx::query("SELECT pg_advisory_xact_lock(hashtext('nv.site-reads'), 0)")
        .execute(&mut *c)
        .await?;
    Ok(())
}

/// Whether an operator has suspended reads of `target` for this workspace, of
/// it for all, of the workspace's sites or of every site.
pub(crate) async fn suspended(
    c: &mut sqlx::PgConnection,
    workspace: &str,
    target: &str,
) -> Result<bool, sqlx::Error> {
    sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
        "SELECT {}",
        SUSPENDED
            .replace("{WORKSPACE}", "$1::uuid")
            .replace("{TARGET}", "$2")
    )))
    .bind(workspace)
    .bind(target)
    .fetch_one(&mut *c)
    .await
}

/// Reads for a proof: of the name in the last hour, and of every name in the
/// last day. A challenge counts all its reads at its last one.
const PROOF_READS: &str = "SELECT COALESCE(sum(reads) FILTER (WHERE target = $1 AND last_read_at > {AT} - interval '1 hour'), 0)::int8,
        COALESCE(sum(reads), 0)::int8
   FROM nv_asset_site_challenges WHERE last_read_at > {AT} - interval '24 hours'";

/// Reads of names proven already, counted alike: an email policy is two reads,
/// and a site keeps only its last look for a proof, so one of the last day is
/// counted as all a day can hold.
const MONITORING_READS: &str = "SELECT o.of_name + l.of_name, o.of_all + l.of_all
   FROM (SELECT COALESCE(sum(r.reads) FILTER (WHERE r.target = $1 AND r.admitted_at > {AT} - interval '1 hour'), 0)::int8 AS of_name,
                COALESCE(sum(r.reads), 0)::int8 AS of_all
           FROM (SELECT s.target, o.admitted_at, CASE o.class WHEN 'dns_email_policy' THEN {EMAIL} ELSE 1 END AS reads
                   FROM nv_asset_site_observations o JOIN nv_asset_sites s ON s.asset_id = o.asset_id AND s.workspace_id = o.workspace_id
                  WHERE o.admitted_at > {AT} - interval '24 hours') r) o,
        (SELECT count(*) FILTER (WHERE target = $1 AND renewal_tried_at > {AT} - interval '1 hour') AS of_name,
                count(*) * {LOOKS} AS of_all
           FROM nv_asset_sites WHERE renewal_tried_at > {AT} - interval '24 hours') l";

/// What a read would add to what is counted of its name's hour and of the
/// deployment's day.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Cost {
    pub(crate) of_name: i64,
    pub(crate) of_all: i64,
}

impl Cost {
    /// `reads` of the name, counted as so many.
    const fn of(reads: i64) -> Self {
        Self {
            of_name: reads,
            of_all: reads,
        }
    }
}

/// Why `target` may not be read now for `reading`, whatever the workspace
/// itself may do: it is suspended, or a bound every workspace shares would be
/// passed by the read's `cost`, the deployment's being `day` reads. Counted
/// with [`count_reads`] held, and never under what was made.
pub(crate) async fn held_back(
    c: &mut sqlx::PgConnection,
    workspace: &str,
    target: &str,
    reading: Reading,
    cost: Cost,
    day: i64,
    now: Instant,
) -> Result<Option<Refusal>, sqlx::Error> {
    if suspended(c, workspace, target).await? {
        return Ok(Some(Refusal::Suspended));
    }
    let made = match reading {
        Reading::Proof => PROOF_READS,
        Reading::Monitoring => MONITORING_READS,
    };
    let (of_name, of_all): (i64, i64) = sqlx::query_as(sqlx::AssertSqlSafe(
        made.replace("{AT}", &instant(2))
            .replace("{EMAIL}", &Class::DnsEmailPolicy.reads().to_string())
            .replace("{LOOKS}", &site::MAX_DAILY_RENEWAL_LOOKS.to_string()),
    ))
    .bind(target)
    .bind(now.micros())
    .fetch_one(&mut *c)
    .await?;
    let over = of_name.saturating_add(cost.of_name) > site::MAX_HOURLY_READS_OF_ANY_NAME
        || of_all.saturating_add(cost.of_all) > reading.share_of(day);
    Ok(over.then_some(Refusal::ReadLimit))
}

/// How many of the workspace's reads are under way, for a proof or under a
/// policy: made or about to be, with no answer yet.
async fn under_way(
    c: &mut sqlx::PgConnection,
    workspace: &str,
    now: Instant,
) -> Result<i64, sqlx::Error> {
    let at = instant(2);
    sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
        "SELECT (SELECT count(*) FROM nv_asset_site_challenges
                  WHERE workspace_id = $1::uuid AND answered_reads < reads
                    AND last_read_at > {at} - interval '{UNDER_WAY_SECONDS} seconds')
              + (SELECT count(*) FROM nv_asset_site_observations
                  WHERE workspace_id = $1::uuid AND state = 'admitted'
                    AND admitted_at > {at} - interval '{UNDER_WAY_SECONDS} seconds')"
    )))
    .bind(workspace)
    .bind(now.micros())
    .fetch_one(&mut *c)
    .await
}

/// How many observations of the workspace's sites were admitted in the last day.
async fn observed_today(
    c: &mut sqlx::PgConnection,
    workspace: &str,
    now: Instant,
) -> Result<i64, sqlx::Error> {
    sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
        "SELECT count(*) FROM nv_asset_site_observations
          WHERE workspace_id = $1::uuid AND admitted_at > {} - interval '24 hours'",
        instant(2)
    )))
    .bind(workspace)
    .bind(now.micros())
    .fetch_one(&mut *c)
    .await
}

/// An observation that is wanted: by an owner now, or by a policy's schedule
/// for the owner who approved it.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Wanted<'a> {
    pub(crate) principal: &'a str,
    pub(crate) workspace: &'a str,
    pub(crate) asset_id: &'a str,
    pub(crate) class: Class,
    pub(crate) target: &'a str,
    pub(crate) scheduled: bool,
}

/// One workspace's registrations, challenges and policies follow one another
/// from here, so two at once cannot both find room under a bound of all its
/// sites.
async fn changes_in_turn(c: &mut sqlx::PgConnection, workspace: &str) -> Result<(), sqlx::Error> {
    sqlx::query("SELECT pg_advisory_xact_lock(hashtext('nv.site-registration'), hashtext($1))")
        .bind(workspace)
        .execute(&mut *c)
        .await?;
    Ok(())
}

/// Whether the workspace has recorded as many registrations, challenges and
/// policies in the last day as it may ([`site::MAX_DAILY_CHANGES`]). Counted
/// with [`changes_in_turn`] held.
async fn day_is_full(
    c: &mut sqlx::PgConnection,
    workspace: &str,
    now: Instant,
) -> Result<bool, sqlx::Error> {
    let made: i64 = sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
        "SELECT count(*) FROM nv_asset_audit
          WHERE workspace_id = $1::uuid AND at > {} - interval '24 hours' AND stage = '{STAGE}'
            AND reason IN ('site_registered', 'site_challenge_issued', 'site_policy_approved')",
        instant(2)
    )))
    .bind(workspace)
    .bind(now.micros())
    .fetch_one(&mut *c)
    .await?;
    Ok(made >= site::MAX_DAILY_CHANGES)
}

/// Whether the principal is still an active owner of the workspace, held so
/// until this transaction ends ([`standing`]).
async fn still_owner(
    c: &mut sqlx::PgConnection,
    workspace: &str,
    principal: &str,
) -> Result<bool, sqlx::Error> {
    Ok(standing(c, workspace, principal).await?.as_deref() == Some("owner"))
}

/// The site's row, locked: what every operation on one site reads first.
/// `None` when the workspace has no such site, or (with `live`) only a
/// removed one.
async fn lock_site(
    c: &mut sqlx::PgConnection,
    workspace: &str,
    asset: &str,
    live: bool,
) -> Result<Option<PgRow>, sqlx::Error> {
    sqlx::query(
        "SELECT kind, target, state, epoch,
                (extract(epoch FROM verified_until) * 1000000)::int8 AS until_micros,
                (extract(epoch FROM proven_at) * 1000000)::int8 AS proven_micros,
                (extract(epoch FROM renewal_tried_at) * 1000000)::int8 AS tried_micros
           FROM nv_asset_sites
          WHERE workspace_id = $1::uuid AND asset_id = $2::uuid AND ($3 = false OR state <> 'removed')
            FOR UPDATE",
    )
    .bind(workspace)
    .bind(asset)
    .bind(live)
    .fetch_optional(&mut *c)
    .await
}

fn state_of(row: &PgRow) -> Result<SiteState, sqlx::Error> {
    SiteState::from_text(&row.try_get::<String, _>("state")?).ok_or_else(|| decode("a site state"))
}

/// A site's policy that is not revoked, as stored.
pub(crate) struct StoredPolicy {
    policy_id: String,
    classes: Vec<Class>,
    interval_seconds: u32,
    daily_budget: u32,
    expires_at: Instant,
    pub(crate) scheduled: bool,
    pub(crate) approved_by: String,
}

impl StoredPolicy {
    fn live(&self) -> LivePolicy<'_> {
        LivePolicy {
            classes: &self.classes,
            interval_seconds: self.interval_seconds,
            daily_budget: self.daily_budget,
            expires_at: self.expires_at,
        }
    }

    /// Whether the policy, not revoked, lets a proof be looked for again at
    /// `now` for `approver`: read on its own, approved by them, not expired.
    fn renews(&self, approver: &str, now: Instant) -> bool {
        self.scheduled && self.approved_by == approver && now < self.expires_at
    }
}

/// The policy a row names, if it names one.
fn stored_policy(row: &PgRow) -> Result<Option<StoredPolicy>, sqlx::Error> {
    let Some(policy_id) = row.try_get::<Option<String>, _>("policy_id")? else {
        return Ok(None);
    };
    let classes = row
        .try_get::<Vec<String>, _>("classes")?
        .iter()
        .map(|text| Class::from_text(text).ok_or_else(|| decode("a class")))
        .collect::<Result<_, _>>()?;
    let unsigned = |column: &str| -> Result<u32, sqlx::Error> {
        u32::try_from(row.try_get::<i32, _>(column)?).map_err(|_| decode("a bound"))
    };
    Ok(Some(StoredPolicy {
        policy_id,
        classes,
        interval_seconds: unsigned("interval_seconds")?,
        daily_budget: unsigned("daily_budget")?,
        expires_at: Instant::from_micros(row.try_get("expires_micros")?),
        scheduled: row.try_get("scheduled")?,
        approved_by: row.try_get("approved_by")?,
    }))
}

/// The site's policy that is not revoked, if any. The site's row is locked
/// already, and every change of a policy locks it first.
pub(crate) async fn live_policy(
    c: &mut sqlx::PgConnection,
    workspace: &str,
    asset: &str,
) -> Result<Option<StoredPolicy>, sqlx::Error> {
    let row = sqlx::query(
        "SELECT policy_id::text, classes, interval_seconds, daily_budget, scheduled, approved_by::text,
                (extract(epoch FROM expires_at) * 1000000)::int8 AS expires_micros
           FROM nv_asset_site_policies
          WHERE workspace_id = $1::uuid AND asset_id = $2::uuid AND revoked_at IS NULL",
    )
    .bind(workspace)
    .bind(asset)
    .fetch_optional(&mut *c)
    .await?;
    row.as_ref().map_or(Ok(None), stored_policy)
}

/// Ends a challenge with `verdict`'s outcome, once.
async fn end_challenge(
    c: &mut sqlx::PgConnection,
    challenge_id: &str,
    verdict: Verdict,
    now: Instant,
) -> Result<(), sqlx::Error> {
    sqlx::query(sqlx::AssertSqlSafe(format!(
        "UPDATE nv_asset_site_challenges SET outcome = $2, consumed_at = {} WHERE challenge_id = $1::uuid",
        instant(3)
    )))
    .bind(challenge_id)
    .bind(verdict.outcome())
    .bind(now.micros())
    .execute(&mut *c)
    .await?;
    Ok(())
}

/// A statement that deletes what is past its retention at `at`.
fn retired(statement: &str, at: &str) -> sqlx::AssertSqlSafe<String> {
    sqlx::AssertSqlSafe(
        statement
            .replace("{AT}", at)
            .replace("{DAYS}", &HISTORY_DAYS.to_string())
            .replace("{LIMIT}", &DELETED.to_string()),
    )
}

/// One step on one site: who it acts for and under which request, as its
/// audit names them.
struct Step<'a> {
    workspace: &'a str,
    asset: &'a str,
    correlation: &'a str,
    actor: Option<&'a str>,
}

impl Step<'_> {
    /// Writes one decision on the site.
    async fn audit(
        &self,
        c: &mut sqlx::PgConnection,
        decision: &str,
        reason: &str,
    ) -> Result<(), sqlx::Error> {
        audit(
            c,
            Some(self.workspace),
            STAGE,
            decision,
            reason,
            self.correlation,
            self.actor,
            None,
            Some(self.asset),
        )
        .await
    }

    /// Writes one decision on the site's observation `observation`.
    async fn audit_observation(
        &self,
        c: &mut sqlx::PgConnection,
        decision: &str,
        reason: &str,
        observation: &str,
    ) -> Result<(), sqlx::Error> {
        sqlx::query(
            "INSERT INTO nv_asset_audit(audit_id, workspace_id, at, stage, decision, reason, correlation_id, actor_principal_id,
                                        asset_id, observation_id)
             VALUES (gen_random_uuid(), $1::uuid, clock_timestamp(), $2, $3, $4, $5, $6::uuid, $7::uuid, $8::uuid)",
        )
        .bind(self.workspace)
        .bind(STAGE)
        .bind(decision)
        .bind(reason)
        .bind(self.correlation)
        .bind(self.actor)
        .bind(self.asset)
        .bind(observation)
        .execute(&mut *c)
        .await?;
        Ok(())
    }

    /// Revokes the site's policy that is not revoked yet, if any, for `by`,
    /// and moves the site's epoch so nothing admitted under it is recorded.
    /// The site's row is locked already.
    async fn end_policy(
        &self,
        c: &mut sqlx::PgConnection,
        by: &str,
        now: Instant,
    ) -> Result<(), sqlx::Error> {
        let ended = sqlx::query(sqlx::AssertSqlSafe(format!(
            "UPDATE nv_asset_site_policies SET revoked_at = {}, revoked_by = $3::uuid
              WHERE workspace_id = $1::uuid AND asset_id = $2::uuid AND revoked_at IS NULL",
            instant(4)
        )))
        .bind(self.workspace)
        .bind(self.asset)
        .bind(by)
        .bind(now.micros())
        .execute(&mut *c)
        .await?
        .rows_affected()
            > 0;
        if ended {
            sqlx::query(
                "UPDATE nv_asset_sites SET epoch = epoch + 1 WHERE workspace_id = $1::uuid AND asset_id = $2::uuid",
            )
            .bind(self.workspace)
            .bind(self.asset)
            .execute(&mut *c)
            .await?;
            self.audit(c, "record", "site_policy_revoked").await?;
        }
        Ok(())
    }

    /// Stops the site's policy from being read on its own, when it was: whoever
    /// approved that is no longer the owner it stood on. The policy stays.
    pub(crate) async fn end_schedule(&self, c: &mut sqlx::PgConnection) -> Result<(), sqlx::Error> {
        let ended = sqlx::query(
            "UPDATE nv_asset_site_policies SET scheduled = false
              WHERE workspace_id = $1::uuid AND asset_id = $2::uuid AND revoked_at IS NULL AND scheduled",
        )
        .bind(self.workspace)
        .bind(self.asset)
        .execute(&mut *c)
        .await?
        .rows_affected()
            > 0;
        if ended {
            self.audit(c, "record", "site_schedule_ended").await?;
        }
        Ok(())
    }

    /// Ends the site's open challenge, if any, as replaced.
    async fn supersede(&self, c: &mut sqlx::PgConnection, now: Instant) -> Result<(), sqlx::Error> {
        sqlx::query(sqlx::AssertSqlSafe(format!(
            "UPDATE nv_asset_site_challenges SET consumed_at = {}, outcome = 'superseded'
              WHERE workspace_id = $1::uuid AND asset_id = $2::uuid AND consumed_at IS NULL",
            instant(3)
        )))
        .bind(self.workspace)
        .bind(self.asset)
        .bind(now.micros())
        .execute(&mut *c)
        .await?;
        Ok(())
    }

    /// Ends every observation of the site nothing will record any more, and
    /// deletes, in bounded batches, what is past [`HISTORY_DAYS`]: an
    /// observation a later successful one of its class replaced, so the
    /// latest success and all that was tried since stay however old, and a
    /// used challenge. Both are audited. The site's row is locked already.
    async fn sweep(&self, c: &mut sqlx::PgConnection, now: Instant) -> Result<(), sqlx::Error> {
        let at = instant(3);
        let abandoned: Vec<String> = sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
            "UPDATE nv_asset_site_observations SET state = 'unavailable', observed_at = {at}
              WHERE workspace_id = $1::uuid AND asset_id = $2::uuid AND state = 'admitted'
                AND admitted_at < {at} - interval '{ABANDONED_SECONDS} seconds'
          RETURNING observation_id::text"
        )))
        .bind(self.workspace)
        .bind(self.asset)
        .bind(now.micros())
        .fetch_all(&mut *c)
        .await?;
        for observation in &abandoned {
            self.audit_observation(c, "record", "site_observation_abandoned", observation)
                .await?;
        }
        let mut deleted = 0;
        for past in [
            "DELETE FROM nv_asset_site_observations WHERE observation_id IN (
               SELECT o.observation_id FROM nv_asset_site_observations o
                WHERE o.workspace_id = $1::uuid AND o.asset_id = $2::uuid AND o.state <> 'admitted'
                  AND o.admitted_at < {AT} - interval '{DAYS} days'
                  AND EXISTS (SELECT 1 FROM nv_asset_site_observations later
                               WHERE later.workspace_id = o.workspace_id AND later.asset_id = o.asset_id
                                 AND later.class = o.class AND later.state = 'recorded'
                                 AND later.admitted_at > o.admitted_at)
                LIMIT {LIMIT})",
            "DELETE FROM nv_asset_site_challenges WHERE challenge_id IN (
               SELECT challenge_id FROM nv_asset_site_challenges
                WHERE workspace_id = $1::uuid AND asset_id = $2::uuid AND consumed_at IS NOT NULL
                  AND issued_at < {AT} - interval '{DAYS} days'
                LIMIT {LIMIT})",
        ] {
            deleted = sqlx::query(retired(past, &at))
                .bind(self.workspace)
                .bind(self.asset)
                .bind(now.micros())
                .execute(&mut *c)
                .await?
                .rows_affected()
                .max(deleted);
        }
        if deleted > 0 {
            self.audit(c, "record", "site_history_deleted").await?;
        }
        Ok(())
    }
}

impl AssetStore {
    /// Registers a site for an owner: `target` as [`site::canonical`] gives
    /// it under the deployment's `policy`, pending until a challenge proves
    /// control. A workspace has one live site per target,
    /// [`site::MAX_LIVE_SITES`] in all, and [`site::MAX_DAILY_CHANGES`]
    /// changes a day. Its sites removed more than [`HISTORY_DAYS`] ago are
    /// deleted here, with all they kept, a batch at a time.
    ///
    /// # Errors
    ///
    /// Any [`StoreError`].
    pub async fn register_site(
        &self,
        principal: &str,
        workspace: &str,
        kind: SiteKind,
        target: &str,
        policy: Policy,
        correlation: &str,
    ) -> Outcome<SiteView> {
        let name = match site::canonical(target, policy) {
            Ok(name) => name,
            Err(refusal) => return Ok(Err(Refused::Site(Refusal::Target(refusal)))),
        };
        let (p, w, k) = (
            principal.to_owned(),
            workspace.to_owned(),
            correlation.to_owned(),
        );
        self.transact(Scope::Owner { principal, workspace }, move |c| {
            Box::pin(async move {
                changes_in_turn(c, &w).await?;
                let now = clock(c).await?;
                let (live, held): (i64, bool) = sqlx::query_as(
                    "SELECT count(*), COALESCE(bool_or(target = $2), false)
                       FROM nv_asset_sites WHERE workspace_id = $1::uuid AND state <> 'removed'",
                )
                .bind(&w)
                .bind(&name)
                .fetch_one(&mut *c)
                .await?;
                if held {
                    return Ok(Err(Refused::Site(Refusal::Exists)));
                }
                if live >= site::MAX_LIVE_SITES {
                    return Ok(Err(Refused::Site(Refusal::Limit)));
                }
                if day_is_full(c, &w, now).await? {
                    return Ok(Err(Refused::Site(Refusal::DailyLimit)));
                }
                sqlx::query(retired(
                    "WITH gone AS (
                       DELETE FROM nv_asset_sites WHERE workspace_id = $1::uuid AND asset_id IN (
                         SELECT asset_id FROM nv_asset_sites
                          WHERE workspace_id = $1::uuid AND state = 'removed' AND removed_at < {AT} - interval '{DAYS} days'
                          LIMIT {LIMIT} FOR UPDATE SKIP LOCKED)
                       RETURNING asset_id)
                     INSERT INTO nv_asset_audit(audit_id, workspace_id, at, stage, decision, reason, correlation_id, actor_principal_id, asset_id)
                     SELECT gen_random_uuid(), $1::uuid, clock_timestamp(), $3, 'record', 'site_history_deleted', $4, $5::uuid, asset_id
                       FROM gone",
                    &instant(2),
                ))
                .bind(&w)
                .bind(now.micros())
                .bind(STAGE)
                .bind(&k)
                .bind(&p)
                .execute(&mut *c)
                .await?;
                let inserted: Option<String> = sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
                    "INSERT INTO nv_asset_sites(asset_id, workspace_id, kind, target, state, registered_by, registered_at)
                     VALUES (gen_random_uuid(), $1::uuid, $2, $3, 'pending', $4::uuid, {})
                     ON CONFLICT DO NOTHING
                     RETURNING asset_id::text",
                    instant(5)
                )))
                .bind(&w)
                .bind(kind.as_str())
                .bind(&name)
                .bind(&p)
                .bind(now.micros())
                .fetch_optional(&mut *c)
                .await?;
                let Some(asset) = inserted else {
                    return Ok(Err(Refused::Site(Refusal::Exists)));
                };
                let step = Step { workspace: &w, asset: &asset, correlation: &k, actor: Some(&p) };
                step.audit(c, "record", "site_registered").await?;
                Ok(Ok(read_view(c, &w, &asset, now).await?))
            })
        })
        .await
    }

    /// Issues a challenge for a live site, replacing any challenge still
    /// open. `token` is a fresh value from the plane's secure random source
    /// (43 base64url characters); only its SHA-256 is kept. The challenge is
    /// bound to the workspace, the site, its exact target, the principal, the
    /// method and the purpose `control`, and is open for 72 hours. What was
    /// read for the challenge it replaces still counts against the day.
    ///
    /// # Errors
    ///
    /// [`StoreError::Configuration`] for a token of another shape; any other
    /// [`StoreError`].
    pub async fn issue_challenge(
        &self,
        principal: &str,
        workspace: &str,
        asset_id: &str,
        method: Method,
        token: &str,
        correlation: &str,
    ) -> Outcome<Issued> {
        if !site::is_token(token) {
            return Err(StoreError::Configuration);
        }
        let digest = site::token_digest(token.as_bytes());
        let (p, w, a, k) = (
            principal.to_owned(),
            workspace.to_owned(),
            asset_id.to_owned(),
            correlation.to_owned(),
        );
        let token = token.to_owned();
        self.transact(Scope::Owner { principal, workspace }, move |c| {
            Box::pin(async move {
                let step = Step { workspace: &w, asset: &a, correlation: &k, actor: Some(&p) };
                let Some(row) = lock_site(c, &w, &a, true).await? else {
                    return Ok(Err(Refused::Unknown));
                };
                changes_in_turn(c, &w).await?;
                let now = clock(c).await?;
                let target: String = row.try_get("target")?;
                let kind = SiteKind::from_text(&row.try_get::<String, _>("kind")?).ok_or_else(|| decode("a site kind"))?;
                if !site::fits(method, kind) {
                    return Ok(Err(Refused::Site(Refusal::MethodUnfit)));
                }
                if suspended(c, &w, &target).await? {
                    return Ok(Err(Refused::Site(Refusal::Suspended)));
                }
                if day_is_full(c, &w, now).await? {
                    return Ok(Err(Refused::Site(Refusal::DailyLimit)));
                }
                step.supersede(c, now).await?;
                let at = instant(8);
                let issued = sqlx::query(sqlx::AssertSqlSafe(format!(
                    "INSERT INTO nv_asset_site_challenges(challenge_id, workspace_id, asset_id, target, method, purpose,
                                                          token_digest, issued_by, issued_at, expires_at)
                     VALUES (gen_random_uuid(), $1::uuid, $2::uuid, $3, $4, 'control', $5, $6::uuid,
                             {at}, {at} + $7::int8 * interval '1 microsecond')
                     RETURNING challenge_id::text, to_char(expires_at AT TIME ZONE 'UTC', {TIME}) AS expires_text"
                )))
                .bind(&w)
                .bind(&a)
                .bind(&target)
                .bind(method.as_str())
                .bind(&digest)
                .bind(&p)
                .bind(site::CHALLENGE_LIFETIME_MICROS)
                .bind(now.micros())
                .fetch_one(&mut *c)
                .await?;
                let challenge_id: String = issued.try_get("challenge_id")?;
                step.audit(c, "record", "site_challenge_issued").await?;
                Ok(Ok(Issued {
                    instructions: site::instructions(method, &target, &challenge_id, &token),
                    challenge_id,
                    method,
                    expires_at: issued.try_get("expires_text")?,
                }))
            })
        })
        .await
    }

    /// Reserves one read of the live site's open challenge for the owner it
    /// was issued to, and counts it, before anything is sent: a read whose
    /// answer never comes back stays counted. One read of a name is under way
    /// at a time, [`site::MAX_READS_UNDER_WAY`] of a workspace's names, and a
    /// name and a workspace are read so many times a day whatever challenge
    /// or registration asks ([`site::MAX_DAILY_READS_OF_NAME`],
    /// [`site::MAX_DAILY_READS`]). A challenge past its end, or whose last
    /// read was never answered, is ended here and not read.
    ///
    /// # Errors
    ///
    /// Any [`StoreError`].
    pub async fn reserve_verification(
        &self,
        principal: &str,
        workspace: &str,
        asset_id: &str,
        correlation: &str,
    ) -> Outcome<Reservation> {
        let (p, w, a, k) = (
            principal.to_owned(),
            workspace.to_owned(),
            asset_id.to_owned(),
            correlation.to_owned(),
        );
        let day = self.site_reads;
        self.transact(Scope::System, move |c| {
            Box::pin(async move {
                let step = Step { workspace: &w, asset: &a, correlation: &k, actor: Some(&p) };
                count_reads(c).await?;
                if lock_site(c, &w, &a, true).await?.is_none() {
                    return Ok(Err(Refused::Unknown));
                }
                let row = sqlx::query(
                    "SELECT challenge_id::text AS challenge_id, method, target, reads,
                            (extract(epoch FROM expires_at) * 1000000)::int8 AS expires_micros
                       FROM nv_asset_site_challenges
                      WHERE workspace_id = $1::uuid AND asset_id = $2::uuid AND issued_by = $3::uuid
                        AND consumed_at IS NULL
                        FOR UPDATE",
                )
                .bind(&w)
                .bind(&a)
                .bind(&p)
                .fetch_optional(&mut *c)
                .await?;
                if !still_owner(c, &w, &p).await? {
                    step.audit(c, "deny", "site_verification_not_owner").await?;
                    return Ok(Ok(Err(Refused::NotOwner)));
                }
                let now = clock(c).await?;
                let Some(row) = row else {
                    return Ok(Ok(Ok(Reservation::NoChallenge)));
                };
                let (challenge_id, target): (String, String) = (row.try_get("challenge_id")?, row.try_get("target")?);
                let method = Method::from_text(&row.try_get::<String, _>("method")?).ok_or_else(|| decode("a method"))?;
                let reads: i32 = row.try_get("reads")?;
                if now >= Instant::from_micros(row.try_get("expires_micros")?) {
                    end_challenge(c, &challenge_id, Verdict::Expired, now).await?;
                    step.audit(c, "deny", Verdict::Expired.reason()).await?;
                    return Ok(Ok(Ok(Reservation::Ended(Verdict::Expired))));
                }
                let at = instant(3);
                let (busy, of_name, of_all): (bool, i64, i64) = sqlx::query_as(sqlx::AssertSqlSafe(format!(
                    "SELECT COALESCE(bool_or(target = $2 AND answered_reads < reads
                                             AND last_read_at > {at} - interval '{UNDER_WAY_SECONDS} seconds'), false),
                            COALESCE(sum(reads) FILTER (WHERE target = $2), 0)::int8,
                            COALESCE(sum(reads), 0)::int8
                       FROM nv_asset_site_challenges
                      WHERE workspace_id = $1::uuid AND last_read_at > {at} - interval '24 hours'"
                )))
                .bind(&w)
                .bind(&target)
                .bind(now.micros())
                .fetch_one(&mut *c)
                .await?;
                if busy {
                    return Ok(Err(Refused::Site(Refusal::VerificationUnderWay)));
                }
                if reads >= site::MAX_CHALLENGE_READS {
                    // Its last read was made and nothing answered it.
                    end_challenge(c, &challenge_id, Verdict::Unavailable, now).await?;
                    step.audit(c, "deny", Verdict::Unavailable.reason()).await?;
                    return Ok(Ok(Ok(Reservation::Ended(Verdict::Consumed))));
                }
                if of_name >= site::MAX_DAILY_READS_OF_NAME || of_all >= site::MAX_DAILY_READS {
                    step.audit(c, "deny", Refusal::VerificationLimit.reason()).await?;
                    return Ok(Ok(Err(Refused::Site(Refusal::VerificationLimit))));
                }
                if let Some(refusal) = held_back(c, &w, &target, Reading::Proof, Cost::of(1), day, now).await? {
                    step.audit(c, "deny", refusal.reason()).await?;
                    return Ok(Ok(Err(Refused::Site(refusal))));
                }
                if under_way(c, &w, now).await? >= site::MAX_READS_UNDER_WAY {
                    return Ok(Err(Refused::Site(Refusal::ReadsUnderWay)));
                }
                let read = reads.saturating_add(1);
                sqlx::query(sqlx::AssertSqlSafe(format!(
                    "UPDATE nv_asset_site_challenges SET reads = $2, last_read_at = {at} WHERE challenge_id = $1::uuid"
                )))
                .bind(&challenge_id)
                .bind(read)
                .bind(now.micros())
                .execute(&mut *c)
                .await?;
                step.audit(c, "allow", "site_verification_reserved").await?;
                Ok(Ok(Ok(Reservation::Read(OpenChallenge { challenge_id, method, target, read }))))
            })
        })
        .await
        // A refusal it audits is committed (`transact` rolls back an `Err`), then given.
        .map(Result::flatten)
    }

    /// Settles a challenge's `read`-th read, as [`Self::reserve_verification`]
    /// reserved it, with what the verification capability read: once, and by
    /// [`site::verdict`] against the challenge and the site, both locked. A
    /// verified one marks the site verified for the method's proof age (seven
    /// days) and moves its epoch. The challenge is consumed once, by the read
    /// [`Verdict::ends`] says ends it: until then a read that proves nothing
    /// leaves it open. A verdict other than `Verified` changes nothing else,
    /// and is audited as refused.
    ///
    /// The principal the challenge was issued to is held to be the owner
    /// still: one who is not proves nothing, and the read stays counted. A
    /// read of a challenge replaced meanwhile is answered and proves nothing.
    /// Any other read than the one reserved last changes nothing.
    ///
    /// # Errors
    ///
    /// Any [`StoreError`].
    pub async fn verify_site(
        &self,
        challenge_id: &str,
        read: i32,
        evidence: &Evidence,
        correlation: &str,
    ) -> Outcome<Verdict> {
        let (id, evidence, k) = (
            challenge_id.to_owned(),
            evidence.clone(),
            correlation.to_owned(),
        );
        self.transact(Scope::System, move |c| {
            Box::pin(async move {
                let Some((w, a)) = sqlx::query_as::<_, (String, String)>(
                    "SELECT workspace_id::text, asset_id::text FROM nv_asset_site_challenges WHERE challenge_id = $1::uuid",
                )
                .bind(&id)
                .fetch_optional(&mut *c)
                .await?
                else {
                    return Ok(Err(Refused::Unknown));
                };
                let Some(site_row) = lock_site(c, &w, &a, false).await? else {
                    return Ok(Err(Refused::Unknown));
                };
                let row = sqlx::query(
                    "SELECT target, method, token_digest, consumed_at IS NOT NULL AS consumed, reads, answered_reads,
                            issued_by::text AS issued_by, (extract(epoch FROM expires_at) * 1000000)::int8 AS expires_micros
                       FROM nv_asset_site_challenges WHERE challenge_id = $1::uuid FOR UPDATE",
                )
                .bind(&id)
                .fetch_one(&mut *c)
                .await?;
                if row.try_get::<i32, _>("reads")? != read || row.try_get::<i32, _>("answered_reads")? >= read {
                    return Ok(Ok(Ok(Verdict::Consumed)));
                }
                sqlx::query("UPDATE nv_asset_site_challenges SET answered_reads = $2 WHERE challenge_id = $1::uuid")
                    .bind(&id)
                    .bind(read)
                    .execute(&mut *c)
                    .await?;
                let by: String = row.try_get("issued_by")?;
                let step = Step { workspace: &w, asset: &a, correlation: &k, actor: Some(&by) };
                if !still_owner(c, &w, &by).await? {
                    step.audit(c, "deny", "site_verification_not_owner").await?;
                    return Ok(Ok(Err(Refused::NotOwner)));
                }
                let now = clock(c).await?;
                let (target, digest): (String, String) = (row.try_get("target")?, row.try_get("token_digest")?);
                let method = Method::from_text(&row.try_get::<String, _>("method")?).ok_or_else(|| decode("a method"))?;
                let challenge = Challenge {
                    challenge_id: &id,
                    target: &target,
                    method,
                    token_digest: &digest,
                    expires_at: Instant::from_micros(row.try_get("expires_micros")?),
                    consumed: row.try_get("consumed")?,
                };
                let site_target: String = site_row.try_get("target")?;
                // A removed site's open challenge was replaced when it was
                // removed; this holds even if one was not.
                let verdict = if state_of(&site_row)? == SiteState::Removed {
                    Verdict::Consumed
                } else {
                    site::verdict(&challenge, &site_target, &evidence, now)
                };
                if verdict != Verdict::Consumed && verdict.ends(read) {
                    end_challenge(c, &id, verdict, now).await?;
                }
                if verdict == Verdict::Verified {
                    let at = instant(5);
                    sqlx::query(sqlx::AssertSqlSafe(format!(
                        "UPDATE nv_asset_sites
                            SET state = 'verified', verified_method = $3, verified_at = {at}, proven_at = {at},
                                verified_until = {at} + $4::int8 * interval '1 microsecond', epoch = epoch + 1
                          WHERE workspace_id = $1::uuid AND asset_id = $2::uuid"
                    )))
                    .bind(&w)
                    .bind(&a)
                    .bind(method.as_str())
                    .bind(method.proof_lifetime_micros())
                    .bind(now.micros())
                    .execute(&mut *c)
                    .await?;
                }
                let decision = if verdict == Verdict::Verified { "allow" } else { "deny" };
                step.audit(c, decision, verdict.reason()).await?;
                Ok(Ok(Ok(verdict)))
            })
        })
        .await
        // A refusal it audits is committed (`transact` rolls back an `Err`), then given.
        .map(Result::flatten)
    }

    /// Approves a monitoring policy for a verified site whose proof stands,
    /// replacing (and revoking) any policy not yet revoked.
    ///
    /// # Errors
    ///
    /// Any [`StoreError`].
    pub async fn approve_policy(
        &self,
        principal: &str,
        workspace: &str,
        asset_id: &str,
        terms: &Terms<'_>,
        correlation: &str,
    ) -> Outcome<SiteView> {
        if !site::terms_hold(terms) {
            return Ok(Err(Refused::Site(Refusal::Terms)));
        }
        let classes: Vec<&'static str> = terms.classes.iter().map(|class| class.as_str()).collect();
        let (interval, budget, lifetime) = (
            i32::try_from(terms.interval_seconds).map_err(|_| StoreError::Configuration)?,
            i32::try_from(terms.daily_budget).map_err(|_| StoreError::Configuration)?,
            i64::from(terms.lifetime_seconds),
        );
        let scheduled = terms.scheduled;
        let (p, w, a, k) = (
            principal.to_owned(),
            workspace.to_owned(),
            asset_id.to_owned(),
            correlation.to_owned(),
        );
        self.transact(Scope::Owner { principal, workspace }, move |c| {
            Box::pin(async move {
                let step = Step { workspace: &w, asset: &a, correlation: &k, actor: Some(&p) };
                let Some(row) = lock_site(c, &w, &a, true).await? else {
                    return Ok(Err(Refused::Unknown));
                };
                changes_in_turn(c, &w).await?;
                let now = clock(c).await?;
                if !site::verified_now(state_of(&row)?, micros_of(&row, "until_micros")?, now) {
                    return Ok(Err(Refused::Site(Refusal::NotVerified)));
                }
                if day_is_full(c, &w, now).await? {
                    return Ok(Err(Refused::Site(Refusal::DailyLimit)));
                }
                step.end_policy(c, &p, now).await?;
                let at = instant(8);
                sqlx::query(sqlx::AssertSqlSafe(format!(
                    "INSERT INTO nv_asset_site_policies(policy_id, workspace_id, asset_id, classes, interval_seconds, daily_budget,
                                                        approved_by, approved_at, expires_at, scheduled)
                     VALUES (gen_random_uuid(), $1::uuid, $2::uuid, $3::text[], $4, $5, $6::uuid,
                             {at}, {at} + $7::int8 * interval '1 second', $9)"
                )))
                .bind(&w)
                .bind(&a)
                .bind(&classes)
                .bind(interval)
                .bind(budget)
                .bind(&p)
                .bind(lifetime)
                .bind(now.micros())
                .bind(scheduled)
                .execute(&mut *c)
                .await?;
                step.audit(c, "allow", "site_policy_approved").await?;
                if scheduled {
                    // Its own row: reads nobody asks for are a consent of their own.
                    step.audit(c, "allow", "site_schedule_approved").await?;
                }
                Ok(Ok(read_view(c, &w, &a, now).await?))
            })
        })
        .await
    }

    /// Revokes a live site's policy and moves its epoch: no observation is
    /// admitted under it again, and none already admitted is recorded. A site
    /// whose policy is already revoked is answered as it stands, unchanged.
    ///
    /// # Errors
    ///
    /// Any [`StoreError`].
    pub async fn revoke_policy(
        &self,
        principal: &str,
        workspace: &str,
        asset_id: &str,
        correlation: &str,
    ) -> Outcome<SiteView> {
        let (p, w, a, k) = (
            principal.to_owned(),
            workspace.to_owned(),
            asset_id.to_owned(),
            correlation.to_owned(),
        );
        self.transact(
            Scope::Owner {
                principal,
                workspace,
            },
            move |c| {
                Box::pin(async move {
                    let step = Step {
                        workspace: &w,
                        asset: &a,
                        correlation: &k,
                        actor: Some(&p),
                    };
                    if lock_site(c, &w, &a, true).await?.is_none() {
                        return Ok(Err(Refused::Unknown));
                    }
                    let now = clock(c).await?;
                    step.end_policy(c, &p, now).await?;
                    Ok(Ok(read_view(c, &w, &a, now).await?))
                })
            },
        )
        .await
    }

    /// Removes a site: its policy is revoked, its open challenge replaced,
    /// its proof cleared and its epoch moved. The target may then be
    /// registered again, as a new site that proves control anew; what was
    /// read of it still counts against its day. The removed site and all it
    /// kept are deleted [`HISTORY_DAYS`] later.
    ///
    /// # Errors
    ///
    /// Any [`StoreError`].
    pub async fn remove_site(
        &self,
        principal: &str,
        workspace: &str,
        asset_id: &str,
        correlation: &str,
    ) -> Outcome<()> {
        let (p, w, a, k) = (
            principal.to_owned(),
            workspace.to_owned(),
            asset_id.to_owned(),
            correlation.to_owned(),
        );
        self.transact(Scope::Owner { principal, workspace }, move |c| {
            Box::pin(async move {
                let step = Step { workspace: &w, asset: &a, correlation: &k, actor: Some(&p) };
                if lock_site(c, &w, &a, true).await?.is_none() {
                    return Ok(Err(Refused::Unknown));
                }
                let now = clock(c).await?;
                step.end_policy(c, &p, now).await?;
                step.supersede(c, now).await?;
                sqlx::query(sqlx::AssertSqlSafe(format!(
                    "UPDATE nv_asset_sites
                        SET state = 'removed', removed_at = {}, verified_method = NULL, verified_at = NULL,
                            verified_until = NULL, proven_at = NULL, epoch = epoch + 1
                      WHERE workspace_id = $1::uuid AND asset_id = $2::uuid",
                    instant(3)
                )))
                .bind(&w)
                .bind(&a)
                .bind(now.micros())
                .execute(&mut *c)
                .await?;
                step.audit(c, "record", "site_removed").await?;
                Ok(Ok(()))
            })
        })
        .await
    }

    /// Admits one observation of `class` reaching `target`, for `principal`,
    /// as [`site::admit`] decides on the site, its live policy and its recent
    /// observations, all read with the site locked. An admitted observation
    /// is recorded with who asked, the site's epoch and the SHA-256 of
    /// `ticket`, a fresh value from the plane's secure random source that the
    /// plane keeps to record the result. A denial is audited and changes
    /// nothing else; a ticket already used changes nothing. The day's budget
    /// is the name's, whatever registration of it was read; the interval is
    /// the site's own.
    ///
    /// A principal who is no longer an active owner is refused first. Then,
    /// whatever is decided, the site's abandoned observations are ended,
    /// each still counted in the day's budget, and its old history deleted.
    ///
    /// # Errors
    ///
    /// [`StoreError::Configuration`] for a ticket of another shape; any other
    /// [`StoreError`].
    #[allow(
        clippy::too_many_arguments,
        reason = "who asks, what is asked for and what it may reach"
    )]
    pub async fn admit_observation(
        &self,
        principal: &str,
        workspace: &str,
        asset_id: &str,
        class: Class,
        target: &str,
        ticket: &str,
        correlation: &str,
    ) -> Outcome<Ticket> {
        let wanted = Wanted {
            principal,
            workspace,
            asset_id,
            class,
            target,
            scheduled: false,
        };
        self.admit(&wanted, ticket, correlation).await
    }

    /// [`Self::admit_observation`], or the same admission made on a policy's
    /// schedule, for the owner who approved it. One made on a schedule is the
    /// service's act, so the audit names no person for it; and being refused is
    /// no decision of anyone's, so it is not audited: the schedule only asks
    /// again. An approver who is no longer the owner ends the schedule instead,
    /// which leaves the policy to be used by hand.
    #[allow(clippy::too_many_lines)] // one admission's facts, in the order they are held and judged
    pub(crate) async fn admit(
        &self,
        asked: &Wanted<'_>,
        ticket: &str,
        correlation: &str,
    ) -> Outcome<Ticket> {
        if !site::is_token(ticket) {
            return Err(StoreError::Configuration);
        }
        let digest = site::token_digest(ticket.as_bytes());
        let (class, scheduled, day) = (asked.class, asked.scheduled, self.site_reads);
        let (p, w, a, wanted, k) = (
            asked.principal.to_owned(),
            asked.workspace.to_owned(),
            asked.asset_id.to_owned(),
            asked.target.to_owned(),
            correlation.to_owned(),
        );
        self.transact(Scope::System, move |c| {
            Box::pin(async move {
                let step = Step {
                    workspace: &w,
                    asset: &a,
                    correlation: &k,
                    actor: (!scheduled).then_some(p.as_str()),
                };
                count_reads(c).await?;
                let Some(row) = lock_site(c, &w, &a, false).await? else {
                    return Ok(Err(Refused::Unknown));
                };
                if !still_owner(c, &w, &p).await? {
                    if scheduled {
                        step.end_schedule(c).await?;
                    } else {
                        step.audit(c, "deny", "site_observation_not_owner").await?;
                    }
                    return Ok(Ok(Err(Refused::NotOwner)));
                }
                let now = clock(c).await?;
                step.sweep(c, now).await?;
                let site_target: String = row.try_get("target")?;
                let epoch: i32 = row.try_get("epoch")?;
                let policy = live_policy(c, &w, &a).await?;
                let read = sqlx::query(filled(
                    "SELECT (SELECT (extract(epoch FROM max(admitted_at)) * 1000000)::int8
                               FROM nv_asset_site_observations
                              WHERE workspace_id = $1::uuid AND asset_id = $2::uuid AND class = $3) AS last_micros,
                            ({DAY_OF_NAME}) AS day_micros
                       FROM nv_asset_sites s WHERE s.workspace_id = $1::uuid AND s.asset_id = $2::uuid",
                    &instant(4),
                ))
                .bind(&w)
                .bind(&a)
                .bind(class.as_str())
                .bind(now.micros())
                .fetch_one(&mut *c)
                .await?;
                let facts = Admission {
                    state: state_of(&row)?,
                    verified_until: micros_of(&row, "until_micros")?,
                    site_target: &site_target,
                    target: &wanted,
                    policy: policy.as_ref().map(StoredPolicy::live),
                    class,
                    last_of_class: micros_of(&read, "last_micros")?,
                    admitted_in_window: u32::try_from(day_of(&read)?.len()).unwrap_or(u32::MAX),
                    now,
                };
                let mut refusal = site::admit(&facts).err().map(Refusal::Denied);
                if refusal.is_none() {
                    let cost = Cost::of(class.reads());
                    refusal = held_back(c, &w, &site_target, Reading::Monitoring, cost, day, now).await?;
                }
                if refusal.is_none() && observed_today(c, &w, now).await? >= site::MAX_DAILY_OBSERVATIONS {
                    refusal = Some(Refusal::ReadLimit);
                }
                if let Some(refusal) = refusal {
                    if scheduled {
                        return Ok(Err(Refused::Site(refusal)));
                    }
                    step.audit(c, "deny", refusal.reason()).await?;
                    return Ok(Ok(Err(Refused::Site(refusal))));
                }
                let Some(StoredPolicy { policy_id, scheduled: on_schedule, approved_by, .. }) = policy else {
                    return Err(decode("an admitted policy"));
                };
                // The schedule reads for who approved this very policy, or not at all.
                if scheduled && !(on_schedule && approved_by == p) {
                    return Ok(Err(Refused::Site(Refusal::Denied(site::Denial::NoPolicy))));
                }
                if under_way(c, &w, now).await? >= site::MAX_READS_UNDER_WAY {
                    return Ok(Ok(Err(Refused::Site(Refusal::ReadsUnderWay))));
                }
                let inserted: Option<String> = sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
                    "INSERT INTO nv_asset_site_observations(observation_id, workspace_id, asset_id, policy_id, class, epoch,
                                                            ticket_digest, state, requested_by, admitted_at, scheduled)
                     VALUES (gen_random_uuid(), $1::uuid, $2::uuid, $3::uuid, $4, $5, $6, 'admitted', $7::uuid, {}, $9)
                     ON CONFLICT (ticket_digest) DO NOTHING
                     RETURNING observation_id::text",
                    instant(8)
                )))
                .bind(&w)
                .bind(&a)
                .bind(&policy_id)
                .bind(class.as_str())
                .bind(epoch)
                .bind(&digest)
                .bind(&p)
                .bind(now.micros())
                .bind(scheduled)
                .fetch_optional(&mut *c)
                .await?;
                let Some(observation_id) = inserted else {
                    return Ok(Err(Refused::Site(Refusal::TicketUsed)));
                };
                step.audit_observation(c, "allow", "site_observation_admitted", &observation_id).await?;
                Ok(Ok(Ok(Ticket {
                    observation_id,
                    class,
                    target: site_target,
                    epoch: i64::from(epoch),
                })))
            })
        })
        .await
        // A denial it audits is committed (`transact` rolls back an `Err`), then given.
        .map(Result::flatten)
    }

    /// Records the result of the observation `ticket` admitted, once. An
    /// unknown or used ticket changes nothing. A result is kept only while
    /// what it was admitted under stands: the principal who asked is still
    /// the workspace's owner, the site's epoch has not moved, and neither its
    /// proof nor its policy has ended ([`site::still_current`]). Otherwise the
    /// observation is marked stale and audited, its result is not kept, and
    /// the caller is refused it.
    ///
    /// # Errors
    ///
    /// Any [`StoreError`].
    pub async fn record_observation(
        &self,
        ticket: &str,
        observed: &Observed,
        correlation: &str,
    ) -> Outcome<()> {
        let (state, result) = match observed {
            Observed::Recorded(value) => {
                let text = value.to_string();
                if !value.is_object() || text.len() > MAX_RESULT_BYTES {
                    return Ok(Err(Refused::OutOfRange));
                }
                ("recorded", Some(text))
            }
            Observed::Unavailable => ("unavailable", None),
        };
        let (digest, k) = (
            site::token_digest(ticket.as_bytes()),
            correlation.to_owned(),
        );
        self.transact(Scope::System, move |c| {
            Box::pin(async move {
                let Some((w, a)) = sqlx::query_as::<_, (String, String)>(
                    "SELECT workspace_id::text, asset_id::text FROM nv_asset_site_observations WHERE ticket_digest = $1",
                )
                .bind(&digest)
                .fetch_optional(&mut *c)
                .await?
                else {
                    return Ok(Err(Refused::Unknown));
                };
                let Some(site_row) = lock_site(c, &w, &a, false).await? else {
                    return Ok(Err(Refused::Unknown));
                };
                let row = sqlx::query(
                    "SELECT o.observation_id::text AS observation_id, o.state, o.epoch, o.requested_by::text AS requested_by, o.scheduled,
                            p.revoked_at IS NOT NULL AS revoked,
                            (extract(epoch FROM p.expires_at) * 1000000)::int8 AS expires_micros
                       FROM nv_asset_site_observations o
                       JOIN nv_asset_site_policies p
                         ON p.policy_id = o.policy_id AND p.asset_id = o.asset_id AND p.workspace_id = o.workspace_id
                      WHERE o.ticket_digest = $1
                        FOR UPDATE OF o",
                )
                .bind(&digest)
                .fetch_one(&mut *c)
                .await?;
                if row.try_get::<String, _>("state")? != "admitted" {
                    return Ok(Err(Refused::Site(Refusal::TicketUsed)));
                }
                let observation: String = row.try_get("observation_id")?;
                let by: Option<String> = row.try_get("requested_by")?;
                // One made on a schedule is the service's act, for the owner it names.
                let actor = by.as_deref().filter(|_| !row.try_get::<bool, _>("scheduled").unwrap_or(false));
                let step = Step { workspace: &w, asset: &a, correlation: &k, actor };
                // One admitted before 050 names nobody it could be kept for.
                let owner = match &by {
                    Some(by) => still_owner(c, &w, by).await?,
                    None => false,
                };
                let now = clock(c).await?;
                let current = site::still_current(
                    state_of(&site_row)?,
                    micros_of(&site_row, "until_micros")?,
                    i64::from(site_row.try_get::<i32, _>("epoch")?),
                    i64::from(row.try_get::<i32, _>("epoch")?),
                    row.try_get("revoked")?,
                    Instant::from_micros(row.try_get("expires_micros")?),
                    now,
                );
                let refused = match (owner, current) {
                    (false, _) => Some(("site_observation_not_owner", Refused::NotOwner)),
                    (true, false) => Some(("site_observation_stale", Refused::Site(Refusal::Stale))),
                    (true, true) => None,
                };
                let (state, result) = if refused.is_some() { ("stale", None) } else { (state, result) };
                sqlx::query(sqlx::AssertSqlSafe(format!(
                    "UPDATE nv_asset_site_observations SET state = $2, observed_at = {}, result = $3::jsonb
                      WHERE ticket_digest = $1",
                    instant(4)
                )))
                .bind(&digest)
                .bind(state)
                .bind(&result)
                .bind(now.micros())
                .execute(&mut *c)
                .await?;
                if let Some((reason, refusal)) = refused {
                    step.audit_observation(c, "deny", reason, &observation).await?;
                    return Ok(Ok(Err(refusal)));
                }
                let reason = if result.is_some() { "site_observation_recorded" } else { "site_observation_unavailable" };
                step.audit_observation(c, "record", reason, &observation).await?;
                Ok(Ok(Ok(())))
            })
        })
        .await
        // A refusal it audits is committed (`transact` rolls back an `Err`), then given.
        .map(Result::flatten)
    }

    /// The workspace's sites that are not removed, newest first.
    ///
    /// # Errors
    ///
    /// Any [`StoreError`].
    pub async fn sites(&self, principal: &str, workspace: &str) -> Outcome<Vec<SiteView>> {
        let w = workspace.to_owned();
        self.snapshot(
            Scope::Owner {
                principal,
                workspace,
            },
            move |c| {
                Box::pin(async move {
                    let rows = sqlx::query(view_sql(
                        "AND s.state <> 'removed' ORDER BY s.registered_at DESC, s.asset_id",
                        "now()",
                    ))
                    .bind(&w)
                    .fetch_all(&mut *c)
                    .await?;
                    Ok(Ok(rows
                        .iter()
                        .map(view_of)
                        .collect::<Result<Vec<_>, _>>()?))
                })
            },
        )
        .await
    }

    /// One site of the workspace, removed or not.
    ///
    /// # Errors
    ///
    /// Any [`StoreError`].
    pub async fn site(
        &self,
        principal: &str,
        workspace: &str,
        asset_id: &str,
    ) -> Outcome<SiteView> {
        let (w, a) = (workspace.to_owned(), asset_id.to_owned());
        self.snapshot(
            Scope::Owner {
                principal,
                workspace,
            },
            move |c| {
                Box::pin(async move {
                    let row = sqlx::query(view_sql("AND s.asset_id = $2::uuid", "now()"))
                        .bind(&w)
                        .bind(&a)
                        .fetch_optional(&mut *c)
                        .await?;
                    match row {
                        Some(row) => Ok(Ok(view_of(&row)?)),
                        None => Ok(Err(Refused::Unknown)),
                    }
                })
            },
        )
        .await
    }

    /// One page of a site's attempts to read `class`, newest first, whatever
    /// came of each, the site removed or not: keyset paged by when each was
    /// admitted, so a page read later starts where the one before ended. At
    /// most `limit` (1 to [`MAX_HISTORY`]), back to [`HISTORY_DAYS`] at least.
    ///
    /// # Errors
    ///
    /// Any [`StoreError`].
    pub async fn site_history(
        &self,
        principal: &str,
        workspace: &str,
        asset_id: &str,
        class: Class,
        before: Option<Cursor>,
        limit: Option<i64>,
    ) -> Outcome<History> {
        let (w, a) = (workspace.to_owned(), asset_id.to_owned());
        let limit = limit.unwrap_or(MAX_HISTORY).clamp(1, MAX_HISTORY);
        self.snapshot(Scope::Owner { principal, workspace }, move |c| {
            Box::pin(async move {
                let target: Option<String> = sqlx::query_scalar(
                    "SELECT target FROM nv_asset_sites WHERE workspace_id = $1::uuid AND asset_id = $2::uuid",
                )
                .bind(&w)
                .bind(&a)
                .fetch_optional(&mut *c)
                .await?;
                let Some(target) = target else {
                    return Ok(Err(Refused::Unknown));
                };
                let (micros, id) = before.map(|cursor| (cursor.micros, cursor.event_id)).unzip();
                let mut rows = sqlx::query(filled(
                    "SELECT o.observation_id::text AS observation_id, {ATTEMPT} AS shown, o.policy_id::text AS policy_id,
                            o.epoch::int8 AS epoch, o.result::text AS result, o.scheduled,
                            to_char(o.admitted_at AT TIME ZONE 'UTC', {TIME}) AS admitted_text,
                            to_char(o.observed_at AT TIME ZONE 'UTC', {TIME}) AS observed_text,
                            (extract(epoch FROM o.admitted_at) * 1000000)::int8 AS admitted_micros,
                            (extract(epoch FROM o.observed_at) * 1000000)::int8 AS observed_micros
                       FROM nv_asset_site_observations o
                      WHERE o.workspace_id = $1::uuid AND o.asset_id = $2::uuid AND o.class = $3
                        AND ($4::int8 IS NULL OR (o.admitted_at, o.observation_id)
                             < ('epoch'::timestamptz + $4::int8 * interval '1 microsecond', $5::uuid))
                      ORDER BY o.admitted_at DESC, o.observation_id DESC
                      LIMIT $6",
                    "now()",
                ))
                .bind(&w)
                .bind(&a)
                .bind(class.as_str())
                .bind(micros)
                .bind(id)
                .bind(limit.saturating_add(1))
                .fetch_all(&mut *c)
                .await?;
                let kept = usize::try_from(limit).unwrap_or(usize::MAX);
                let more = rows.len() > kept;
                rows.truncate(kept);
                let next_cursor = match rows.last() {
                    Some(last) if more => Some(
                        Cursor {
                            micros: last.try_get("admitted_micros")?,
                            event_id: last.try_get("observation_id")?,
                        }
                        .to_string(),
                    ),
                    _ => None,
                };
                Ok(Ok(History {
                    observations: rows.iter().map(|row| past_of(row, class, &target)).collect::<Result<Vec<_>, _>>()?,
                    next_cursor,
                }))
            })
        })
        .await
    }
}

/// One past attempt, its findings judged at the instant it was observed.
fn past_of(row: &PgRow, class: Class, target: &str) -> Result<PastView, sqlx::Error> {
    let state: String = row.try_get("shown")?;
    let observed_at: Option<String> = row.try_get("observed_text")?;
    let result = row
        .try_get::<Option<String>, _>("result")?
        .map(|text| serde_json::from_str::<serde_json::Value>(&text))
        .transpose()
        .map_err(|_| decode("a result"))?;
    let kept: Vec<ObservationView> = match &result {
        Some(result) => vec![ObservationView {
            observation_id: row.try_get("observation_id")?,
            class: class.as_str().to_owned(),
            policy_id: row.try_get("policy_id")?,
            epoch: row.try_get("epoch")?,
            observed_at: observed_at.clone().unwrap_or_default(),
            result: result.clone(),
        }],
        None => Vec::new(),
    };
    Ok(PastView {
        findings: micros_of(row, "observed_micros")?
            .map_or_default(|at| site_findings::findings(target, &kept, at)),
        unjudged: site_findings::unjudged(&kept),
        attempt: AttemptView {
            observation_id: row.try_get("observation_id")?,
            admitted_at: row.try_get("admitted_text")?,
            ended_at: observed_at.filter(|_| state != "abandoned"),
            state,
            scheduled: row.try_get("scheduled")?,
        },
        class: class.as_str().to_owned(),
        policy_id: row.try_get("policy_id")?,
        epoch: row.try_get("epoch")?,
        result,
    })
}
