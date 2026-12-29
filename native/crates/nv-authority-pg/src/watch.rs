//! A connected repository that is followed because its owner asked (NX-7,
//! ADR-123, migration 056).
//!
//! A watch is the owner's approval. A signed push is written down as an event
//! before it is answered, and is only ever a reason to look: the plane then
//! asks the provider where the default branch is, and a scan reads that commit.
//! So a delivery that comes twice, late, out of order or not at all leads to
//! the same place, and nothing a delivery says is read as a place to read.
//!
//! A look is reserved ([`AssetStore::begin_look`]), made outside any
//! transaction, and settled ([`AssetStore::settle_look`]) only by who reserved
//! it, while everything it stands on still stands. It is charged as it begins:
//! one that is lost, with its process or in a slow answer, has already been
//! waited out, and is not made again at every turn.
//!
//! Locks are taken in one order everywhere, which is the order revocations
//! take them (ADR-113 section 9): the workspace's admission, the connection,
//! the grant, the watch, then the scan, and the approver's standing last. A push
//! takes the watch alone.

use nv_authority::connection::BranchMove;
use nv_authority::session::Instant;
use serde::Serialize;
use sqlx::Row;
use sqlx::postgres::PgRow;

use crate::StoreError;
use crate::assets::{
    AUTHORITY, AssetStore, Authorised, Outcome, Refused, Scope, audit, authorised, micros_of,
};
use crate::head::{Asked, keep_head};
use crate::scans::{
    LIVE_SCANS_PER_WORKSPACE, NewScan, admission, hold_authority, insert_scan, standing,
};

/// How long an approval lasts, in days: no longer, whatever is renewed meanwhile.
pub const APPROVED_DAYS: i32 = 90;
/// The most repositories one workspace follows.
pub const WATCHES_PER_WORKSPACE: i64 = 50;
/// The most of a workspace's live scans that nobody asked for one by one: the
/// rest of [`LIVE_SCANS_PER_WORKSPACE`] is always left to people.
pub const AUTOMATIC_LIVE: i64 = 5;
/// The least time between two automatic scans of one repository.
const SPACING_SECONDS: i64 = 300;
/// The most automatic scans of one repository in a day.
pub const AUTOMATIC_PER_DAY: i64 = 24;
/// How often in a day one commit is tried again after a failure that was not its own.
const TRIES_PER_COMMIT: i64 = 3;
/// Why a scan failed when what is in the commit is the reason: trying again
/// would say the same. Every other reason says nothing of the commit.
const ITS_OWN: [&str; 3] = ["budget_exceeded", "engine_error", "publication_invalid"];
/// The files automatic scans may read through one connection in an hour. Each is
/// a request to GitHub, which allows an installation 5,000 an hour at least, so
/// half is left to what people ask for. What a scan will read is not known
/// before it has: it is taken to be what the repository's last one did. One
/// repository larger than all of it is read when nothing else was in that hour,
/// which it is given by holding back the others once it has waited an hour.
const FILES_PER_HOUR: i64 = 2_500;
/// What a scan is taken to read of a repository that none has read yet.
const FILES_UNKNOWN: i64 = 500;
/// How long a push waits for the ones that follow it.
const BURST_SECONDS: i64 = 3;
/// The least time between two looks at one repository.
const REST_SECONDS: i64 = 60;
/// How long a look may take before another may be made in its place.
pub const LOOK_SECONDS: i64 = 60;
/// How often a branch is looked at although no push was delivered.
const CATCH_UP_SECONDS: i64 = 3_600;
/// How long an event is kept.
pub(crate) const EVENT_DAYS: i32 = 90;
/// The most files of dropped listings one call lets go of.
const FILES_AT_ONCE: u64 = 5_000;
/// The most events one call lets go of.
const EVENTS_AT_ONCE: u64 = 500;
/// The most listings one call begins to drop, and the most approvals it ends.
const AT_ONCE: u64 = 20;
/// The most events one read of a repository's gives, the latest first.
const EVENTS_SHOWN: i64 = 20;

/// How often a schedule scans.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Every {
    Day,
    Week,
}

impl Every {
    const fn hours(self) -> i32 {
        match self {
            Self::Day => 24,
            Self::Week => 168,
        }
    }

    const fn as_str(self) -> &'static str {
        match self {
            Self::Day => "day",
            Self::Week => "week",
        }
    }

    #[must_use]
    pub fn from_text(text: &str) -> Option<Self> {
        match text {
            "day" => Some(Self::Day),
            "week" => Some(Self::Week),
            _ => None,
        }
    }

    const fn from_hours(hours: i32) -> Option<Self> {
        match hours {
            24 => Some(Self::Day),
            168 => Some(Self::Week),
            _ => None,
        }
    }
}

/// What an owner approves for one repository. Whether it is paused is no part of
/// it: that is asked for on its own, so nobody renews an approval by pausing it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Wish {
    pub on_push: bool,
    pub every: Option<Every>,
}

/// Why an automatic scan exists.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Trigger {
    /// A signed push was delivered.
    Push,
    /// The owner's schedule.
    Schedule,
    /// The branch had moved, and no push had said so.
    CatchUp,
}

impl Trigger {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Push => "push",
            Self::Schedule => "schedule",
            Self::CatchUp => "catch_up",
        }
    }

    const fn admitted(self) -> &'static str {
        match self {
            Self::Push => "admitted_push",
            Self::Schedule => "admitted_schedule",
            Self::CatchUp => "admitted_catch_up",
        }
    }
}

/// A watch as its owner sees it. It names no delivery and no other workspace.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct WatchView {
    pub asset_id: String,
    pub full_name: String,
    /// The branch that is followed: the repository's default one.
    pub branch: String,
    pub on_push: bool,
    pub every: Option<&'static str>,
    /// `active`, `paused` or `ended`.
    pub state: &'static str,
    /// Why it ended: `owner`, `access_ended`, `expired` or `approver_not_owner`.
    pub ended_reason: Option<String>,
    pub ended_at: Option<String>,
    pub approved_at: String,
    pub expires_at: String,
    /// When the last look was answered or failed, and what came of it. One that
    /// is under way is not told of; `no_room` says that one waits for a place.
    pub last_look_at: Option<String>,
    pub last_outcome: Option<String>,
    /// How many looks in a row have failed.
    pub failures: i32,
    /// When it next asks; none while paused, ended, or while a scan is queued or running.
    pub next_look_at: Option<String>,
    /// When a push to the branch last arrived; none yet, under any approval.
    pub last_delivery_at: Option<String>,
    /// Pushes that arrived and no look has answered yet.
    pub pending: i64,
    /// The repository's scan that is queued or running, which a look waits for.
    pub live_scan_id: Option<String>,
}

/// A change at the provider as its owner sees it, and what came of it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct EventView {
    pub event_id: String,
    /// `delivery`: a signed push told of it. `look`: a look found it, and no push here had.
    pub source: String,
    pub branch: String,
    /// The tips the provider gave; what was scanned is the scan's own to say.
    pub before: Option<String>,
    pub after: Option<String>,
    /// The provider's own time of it, as it said it; else none.
    pub occurred_at: Option<String>,
    pub received_at: String,
    /// `pending`, or `settled` with an outcome.
    pub state: String,
    pub outcome: Option<String>,
    pub settled_at: Option<String>,
    /// The scan it led to, or the one that already answers it.
    pub scan_id: Option<String>,
}

/// A repository whose branch is to be looked at now.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Due {
    pub watch_id: String,
    pub workspace_id: String,
    pub asset_id: String,
}

/// A look [`AssetStore::begin_look`] reserved. It is settled once, by whoever
/// holds it: made nowhere else, and never copied.
#[derive(Debug)]
pub struct Look {
    pub workspace_id: String,
    pub asset_id: String,
    /// Whose approval it is made on, and so whose standing.
    pub approved_by: String,
    pub trigger: Trigger,
    /// Whether the connection may be verified for it, if the provider answers as
    /// though the access were gone: once when looks begin to fail, and once a
    /// day while they go on failing.
    pub may_verify: bool,
    watch_id: String,
    digest: String,
    /// What was received by then is what this look answers.
    covers: Instant,
}

/// Where the provider says the default branch is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Head {
    pub branch: String,
    pub sha: String,
}

/// What an automatic scan would run, and the authority the look was made under.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Offer {
    pub authority_id: String,
    pub authority_epoch: u64,
    pub engine_version: &'static str,
    pub ruleset: &'static str,
    /// The digest of those rules, where the deployment pins one: a commit read
    /// under another is read again.
    pub ruleset_digest: Option<String>,
    pub budget: crate::scans::Budget,
}

/// What came of a settled look.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Settled {
    /// This scan was queued.
    Scan(String),
    /// Nothing is to be scanned: why, and the scan that says so.
    Nothing(&'static str),
    /// Not now: a scan is under way, or there is no room. What was pushed waits.
    Later(&'static str),
    /// The authority no longer allows it.
    Refused(&'static str),
}

/// What became of a delivered push.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Taken {
    Fresh,
    /// The same delivery, or the same bytes under another id.
    Duplicate,
    /// Nobody asked for this branch to be followed here: nothing was written.
    Unwatched,
}

/// A push as it was delivered and verified.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Push<'a> {
    pub issuer: &'a str,
    pub installation: u64,
    pub delivery: &'a str,
    pub digest: &'a str,
    pub moved: &'a BranchMove,
}

/// What [`AssetStore::tidy_watches`] let go of, and whether it stopped at what
/// one call may: there is more.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Tidied {
    pub gone: u64,
    pub more: bool,
}

/// What the scans of a repository say of one commit, by the engine and the
/// rules a scan would have now: what others said of it is not known of these.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct Known {
    /// A scan that read it.
    succeeded: Option<String>,
    /// The last that ended, as `(scan, state, reason)`.
    last: Option<(String, String, String)>,
    /// How many automatic ones began in the last day.
    tries: i64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Decision {
    Scan,
    /// Settled without one, by this scan.
    Nothing(&'static str, String),
    /// Not now: it is asked again in a minute.
    Later(&'static str),
}

/// Whether a commit is to be scanned. A schedule always scans: its owner asked
/// for a scan and not for a look. Otherwise a commit is scanned until a scan has
/// read it, and is left alone only for a reason of its own: a person cancelled
/// its scan, or what is in it cannot be scanned. A scan that lost its access, its
/// worker or GitHub says nothing of the commit, so it is tried again, a few
/// times a day: whoever can make a scan fail must not choose what is not read.
/// Tried that often, what was pushed is answered so, and the hourly looks try
/// again a day after: another commit does not wait for it.
fn decide(trigger: Trigger, known: Known) -> Decision {
    if trigger == Trigger::Schedule {
        return Decision::Scan;
    }
    if let Some(scan) = known.succeeded {
        return Decision::Nothing("no_new_commit", scan);
    }
    if let Some((scan, state, reason)) = known.last {
        if state == "cancelled" {
            return Decision::Nothing("cancelled", scan);
        }
        if ITS_OWN.contains(&reason.as_str()) {
            return Decision::Nothing("cannot_be_scanned", scan);
        }
        if known.tries >= TRIES_PER_COMMIT {
            return Decision::Nothing("tried_too_often", scan);
        }
    }
    Decision::Scan
}

/// How long after its `failures`th failure in a row a look is made again, in
/// seconds: from the minute between any two, doubling, to the hour a branch is
/// looked at anyway.
fn backoff(failures: i32) -> i64 {
    let doubled = u32::try_from(failures.saturating_sub(1))
        .ok()
        .and_then(|n| REST_SECONDS.checked_shl(n.min(16)));
    doubled.unwrap_or(REST_SECONDS).min(CATCH_UP_SECONDS)
}

const TIME: &str = "'YYYY-MM-DD\"T\"HH24:MI:SS\"Z\"'";

/// When there is room for one more automatic scan of the repository, if not
/// now: past the workspace's, the repository's or its connection's bound, and
/// whether the last alone keeps it. Of the files, what a scan that is queued or
/// running may still read counts too, or several asked for at once would each
/// find that nothing has been read. One that has waited an hour for them holds
/// back those that have waited less, or small ones that fit would pass a large
/// one for ever.
const ROOM: &str = "WITH mine AS (
     SELECT r.connection_id, w.files_wait_since
       FROM nv_asset_repositories r LEFT JOIN nv_asset_watches w ON w.asset_id = r.asset_id AND w.ended_at IS NULL
      WHERE r.asset_id = $2::uuid AND r.workspace_id = $1::uuid
   ), read AS (
     SELECT s.asset_id, s.state IN ('queued', 'running') AS live, s.files_served
       FROM mine
       JOIN nv_asset_repositories r ON r.connection_id = mine.connection_id
       JOIN nv_code_scans s ON s.asset_id = r.asset_id AND s.trigger <> 'person' AND s.requested_at > clock_timestamp() - interval '1 day'
      WHERE s.state IN ('queued', 'running') OR s.claimed_at > clock_timestamp() - interval '1 hour'
   ), expected AS (
     SELECT a.asset_id, COALESCE((SELECT n.files_served FROM nv_code_scans n WHERE n.asset_id = a.asset_id AND n.state = 'succeeded'
                                   ORDER BY n.finished_at DESC LIMIT 1), $8) AS likely
       FROM (SELECT asset_id FROM read WHERE live UNION SELECT $2::uuid) a
   ), files AS (
     SELECT COALESCE(sum(CASE WHEN read.live THEN GREATEST(read.files_served, e.likely) ELSE read.files_served END), 0) AS charged,
            COALESCE(bool_or(read.live), false) AS live
       FROM read LEFT JOIN expected e ON e.asset_id = read.asset_id
   ), bounds AS (SELECT k.at, GREATEST(
     CASE WHEN (SELECT count(*) FROM nv_code_scans s WHERE s.workspace_id = $1::uuid AND s.state IN ('queued', 'running') AND s.trigger <> 'person') >= $3
            OR (SELECT count(*) FROM nv_code_scans s WHERE s.workspace_id = $1::uuid AND s.state IN ('queued', 'running')) >= $4
          THEN k.at + interval '1 minute' END,
     (SELECT max(s.requested_at) + $5::int8 * interval '1 second' FROM nv_code_scans s WHERE s.asset_id = $2::uuid AND s.trigger <> 'person'),
     (SELECT s.requested_at + interval '1 day' FROM nv_code_scans s
       WHERE s.asset_id = $2::uuid AND s.trigger <> 'person' AND s.requested_at > k.at - interval '1 day'
       ORDER BY s.requested_at DESC OFFSET $6 - 1 LIMIT 1)) AS others,
     CASE WHEN files.charged > 0 AND files.charged + (SELECT likely FROM expected WHERE asset_id = $2::uuid) > $7
            OR $9 AND EXISTS (SELECT 1 FROM mine JOIN nv_asset_repositories r ON r.connection_id = mine.connection_id JOIN nv_asset_watches o ON o.asset_id = r.asset_id
                        WHERE o.asset_id <> $2::uuid AND o.ended_at IS NULL AND o.paused_at IS NULL AND o.expires_at > k.at
                          AND o.files_wait_since < k.at - interval '1 hour' AND o.files_wait_since < COALESCE(mine.files_wait_since, k.at))
          THEN k.at + CASE WHEN files.live THEN interval '1 minute' ELSE interval '10 minutes' END END AS files
   FROM (SELECT clock_timestamp() AS at) k, files)
   SELECT (extract(epoch FROM GREATEST(others, files)) * 1000000)::int8 AS until, (extract(epoch FROM at) * 1000000)::int8 AS now,
          files IS NOT NULL AND COALESCE(others <= at, true) AS for_files
     FROM bounds";

/// The instant [`ROOM`] gives, when it is still to come, and whether it is the
/// connection's files alone that are waited for. `turns`: whether one that has
/// waited longer goes first, which is asked as a look begins; its turn is not
/// taken from it again as it settles.
async fn full_until(
    c: &mut sqlx::PgConnection,
    workspace: &str,
    asset: &str,
    turns: bool,
) -> Result<Option<(Instant, bool)>, sqlx::Error> {
    let row = sqlx::query(ROOM)
        .bind(workspace)
        .bind(asset)
        .bind(AUTOMATIC_LIVE)
        .bind(i64::from(LIVE_SCANS_PER_WORKSPACE))
        .bind(SPACING_SECONDS)
        .bind(AUTOMATIC_PER_DAY)
        .bind(FILES_PER_HOUR)
        .bind(FILES_UNKNOWN)
        .bind(turns)
        .fetch_one(&mut *c)
        .await?;
    let (now, for_files): (i64, bool) = (row.try_get("now")?, row.try_get("for_files")?);
    let until = micros_of(&row, "until")?.filter(|until| until.micros() > now);
    Ok(until.map(|until| (until, for_files)))
}

/// Whether the schedule of the watch `w` is owed a scan: its last did not read
/// its commit, for no reason of the commit's, and none has since. It is made
/// again so many times a day.
fn owed() -> String {
    format!(
        "(w.every_hours IS NOT NULL
          AND COALESCE((SELECT s.state IN ('failed', 'fenced') AND s.reason NOT IN ('{}')
                               AND NOT EXISTS (SELECT 1 FROM nv_code_scans n WHERE n.asset_id = s.asset_id AND n.state = 'succeeded' AND n.requested_at > s.requested_at)
                          FROM nv_code_scans s WHERE s.asset_id = w.asset_id AND s.trigger = 'schedule' ORDER BY s.requested_at DESC LIMIT 1), false)
          AND (SELECT count(*) FROM nv_code_scans s WHERE s.asset_id = w.asset_id AND s.trigger = 'schedule'
                  AND s.requested_at > clock_timestamp() - interval '1 day') < {TRIES_PER_COMMIT})",
        ITS_OWN.join("', '")
    )
}

/// Settles what a watch has pending: all of it, or what was received by `until`.
async fn settle_events(
    c: &mut sqlx::PgConnection,
    watch: &str,
    until: Option<Instant>,
    outcome: &str,
    scan: Option<&str>,
) -> Result<u64, sqlx::Error> {
    Ok(sqlx::query(
        "UPDATE nv_asset_events SET state = 'settled', outcome = $2, settled_at = clock_timestamp(), scan_id = $3::uuid
          WHERE watch_id = $1::uuid AND state = 'pending'
            AND ($4::int8 IS NULL OR received_at <= timestamptz 'epoch' + $4::int8 * interval '1 microsecond')",
    )
    .bind(watch)
    .bind(outcome)
    .bind(scan)
    .bind(until.map(Instant::micros))
    .execute(&mut *c)
    .await?
    .rows_affected())
}

/// Ends the watches these repositories have, if any, in the transaction that
/// ends what they stand on, and settles what was pending for them. The caller
/// holds the connection or the grant already: a watch is locked after both.
pub(crate) async fn end_watches(
    c: &mut sqlx::PgConnection,
    assets: &[String],
    reason: &str,
    actor: Option<&str>,
    correlation: &str,
) -> Result<u64, sqlx::Error> {
    let ended: Vec<(String, String, String)> = sqlx::query_as(
        "UPDATE nv_asset_watches SET ended_at = clock_timestamp(), ended_reason = $2, look_digest = NULL, look_until = NULL
          WHERE asset_id = ANY($1::uuid[]) AND ended_at IS NULL
      RETURNING watch_id::text, workspace_id::text, asset_id::text",
    )
    .bind(assets)
    .bind(reason)
    .fetch_all(&mut *c)
    .await?;
    let mut count = 0_u64;
    for (watch, workspace, asset) in ended {
        settle_events(c, &watch, None, "watch_ended", None).await?;
        let said = match reason {
            "access_ended" => "watch_access_ended",
            "expired" => "watch_expired",
            "approver_not_owner" => "watch_approver_not_owner",
            _ => "watch_ended",
        };
        audit(
            c,
            Some(&workspace),
            "watch",
            "record",
            said,
            correlation,
            actor,
            None,
            Some(&asset),
        )
        .await?;
        count = count.saturating_add(1);
    }
    Ok(count)
}

/// After a verification that passed: a watch that was failing looks again, as
/// soon as two looks may follow one another, for what it failed on may be
/// mended. One whose look was lost is failing too; one that is looking is not.
pub(crate) async fn look_again(
    c: &mut sqlx::PgConnection,
    connection: &str,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "UPDATE nv_asset_watches w
            SET failures = 0, look_digest = NULL, look_until = NULL,
                not_before = GREATEST(clock_timestamp(), w.last_look_at + $2::int8 * interval '1 second'),
                next_look_at = GREATEST(clock_timestamp(), w.last_look_at + $2::int8 * interval '1 second')
           FROM nv_asset_repositories r
          WHERE r.asset_id = w.asset_id AND r.connection_id = $1::uuid AND w.ended_at IS NULL
            AND w.failures > 0 AND (w.look_until IS NULL OR w.look_until <= clock_timestamp())",
    )
    .bind(connection)
    .bind(REST_SECONDS)
    .execute(&mut *c)
    .await?;
    Ok(())
}

/// Whether the repository is one of the workspace's, selected or not.
async fn holds_asset(
    c: &mut sqlx::PgConnection,
    workspace: &str,
    asset: &str,
) -> Result<bool, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM nv_asset_repositories WHERE workspace_id = $1::uuid AND asset_id = $2::uuid)",
    )
    .bind(workspace)
    .bind(asset)
    .fetch_one(&mut *c)
    .await
}

/// The live watch of a repository, locked.
async fn live_watch(
    c: &mut sqlx::PgConnection,
    workspace: &str,
    asset: &str,
) -> Result<Option<PgRow>, sqlx::Error> {
    sqlx::query(
        "SELECT watch_id::text, on_push, every_hours, paused_at IS NOT NULL AS paused, expires_at > clock_timestamp() AS standing
           FROM nv_asset_watches
          WHERE workspace_id = $1::uuid AND asset_id = $2::uuid AND ended_at IS NULL
            FOR NO KEY UPDATE",
    )
    .bind(workspace)
    .bind(asset)
    .fetch_optional(&mut *c)
    .await
}

fn view_of(row: &PgRow) -> Result<WatchView, sqlx::Error> {
    let every: Option<i32> = row.try_get("every_hours")?;
    Ok(WatchView {
        asset_id: row.try_get("asset_id")?,
        full_name: row.try_get("full_name")?,
        branch: row.try_get("default_branch")?,
        on_push: row.try_get("on_push")?,
        every: every.and_then(Every::from_hours).map(Every::as_str),
        state: match row.try_get::<String, _>("state")?.as_str() {
            "active" => "active",
            "paused" => "paused",
            _ => "ended",
        },
        ended_reason: row.try_get("ended_reason")?,
        ended_at: row.try_get("ended_text")?,
        approved_at: row.try_get("approved_text")?,
        expires_at: row.try_get("expires_text")?,
        last_look_at: row.try_get("looked_text")?,
        last_outcome: row.try_get("last_outcome")?,
        failures: row.try_get("failures")?,
        next_look_at: row.try_get("next_text")?,
        last_delivery_at: row.try_get("delivered_text")?,
        pending: row.try_get("pending")?,
        live_scan_id: row.try_get("live_scan")?,
    })
}

/// How a look ends its reservation, whatever it found: when the next is, and
/// what is said of this one.
struct Next<'a> {
    outcome: &'a str,
    /// Where it found the branch, when that was answered; none when it waits,
    /// so that the look that answers it still sees what moved.
    seen: Option<&'a str>,
    /// Whether to look again as soon as may be: something still waits.
    soon: bool,
    /// Whether it made the schedule's scan. An hour on it is looked up whether
    /// that scan read the commit, and the schedule waits from now.
    scheduled: bool,
}

async fn rest(c: &mut sqlx::PgConnection, watch: &str, next: &Next<'_>) -> Result<(), sqlx::Error> {
    sqlx::query(
        "WITH k AS (SELECT clock_timestamp() AS at, random() AS r)
         UPDATE nv_asset_watches w
            SET look_digest = NULL, look_until = NULL, failures = 0, last_outcome = $2, settled_at = k.at, seen_sha = COALESCE($7, w.seen_sha),
                not_before = k.at + $3::int8 * interval '1 second',
                last_scheduled_at = CASE WHEN $5 THEN k.at ELSE w.last_scheduled_at END,
                next_look_at = GREATEST(k.at + $3::int8 * interval '1 second', LEAST(
                  CASE WHEN $4 OR w.on_push AND EXISTS (SELECT 1 FROM nv_asset_events e WHERE e.watch_id = w.watch_id AND e.state = 'pending') THEN k.at END,
                  -- A tenth either way, so that what was approved together is not asked together for ever.
                  CASE WHEN w.on_push OR $5 THEN k.at + $6::int8 * (0.9 + 0.2 * k.r) * interval '1 second' END,
                  CASE WHEN w.every_hours IS NOT NULL
                       THEN COALESCE(CASE WHEN $5 THEN k.at ELSE w.last_scheduled_at END, k.at) + w.every_hours * interval '1 hour' END))
           FROM k WHERE w.watch_id = $1::uuid",
    )
    .bind(watch)
    .bind(next.outcome)
    .bind(REST_SECONDS)
    .bind(next.soon)
    .bind(next.scheduled)
    .bind(CATCH_UP_SECONDS)
    .bind(next.seen)
    .execute(&mut *c)
    .await?;
    Ok(())
}

/// A look that failed keeps what it was charged as it began. What it failed on
/// is said, and recorded when it is not what the last one failed on: a branch
/// that cannot be reached for a week is one line of the activity.
async fn failed(
    c: &mut sqlx::PgConnection,
    look: &Look,
    reason: &str,
    verified: bool,
    correlation: &str,
) -> Result<(), sqlx::Error> {
    let before: Option<String> =
        sqlx::query_scalar("SELECT last_outcome FROM nv_asset_watches WHERE watch_id = $1::uuid")
            .bind(&look.watch_id)
            .fetch_one(&mut *c)
            .await?;
    sqlx::query(
        "UPDATE nv_asset_watches
            SET look_digest = NULL, look_until = NULL, last_outcome = $2, settled_at = clock_timestamp(),
                verified_at = CASE WHEN $3 THEN clock_timestamp() ELSE verified_at END
          WHERE watch_id = $1::uuid",
    )
    .bind(&look.watch_id)
    .bind(reason)
    .bind(verified)
    .execute(&mut *c)
    .await?;
    if before.as_deref() != Some(reason) {
        audit(
            c,
            Some(&look.workspace_id),
            "watch",
            "deny",
            reason,
            correlation,
            None,
            None,
            Some(&look.asset_id),
        )
        .await?;
    }
    Ok(())
}

/// Whether the look still holds its watch, which is locked from here on: not
/// settled or replaced, in time, and the watch neither ended, paused nor over.
async fn held(c: &mut sqlx::PgConnection, look: &Look) -> Result<bool, sqlx::Error> {
    Ok(sqlx::query(
        "SELECT 1 FROM nv_asset_watches
          WHERE watch_id = $1::uuid AND look_digest = $2 AND look_until > clock_timestamp()
            AND ended_at IS NULL AND paused_at IS NULL AND expires_at > clock_timestamp()
            FOR NO KEY UPDATE",
    )
    .bind(&look.watch_id)
    .bind(&look.digest)
    .fetch_optional(&mut *c)
    .await?
    .is_some())
}

/// What the repository's scans say of `sha`, of those the engine and the rules
/// on offer made: after either changes, a commit is read again. So is one whose
/// result is from before what a repository waives was listed (ADR-130). No more
/// of those are left out of the tries than a commit has in a day: a worker of
/// that release that still runs would else be asked for it every hour. One whose
/// last scan somebody ended is left alone all the same: when that was, by which
/// release, nothing says.
async fn known(
    c: &mut sqlx::PgConnection,
    look: &Look,
    sha: &str,
    offer: &Offer,
) -> Result<Known, sqlx::Error> {
    let succeeded = sqlx::query_scalar(
        "SELECT scan_id::text FROM nv_code_scans
          WHERE workspace_id = $1::uuid AND asset_id = $2::uuid AND commit_sha = $3 AND state = 'succeeded' AND engine_version = $4 AND ruleset = $5
            AND ($6::text IS NULL OR ruleset_digest = $6) AND coverage ->> 'waived' = 'listed'
          ORDER BY requested_at DESC LIMIT 1",
    )
    .bind(&look.workspace_id)
    .bind(&look.asset_id)
    .bind(sha)
    .bind(offer.engine_version)
    .bind(offer.ruleset)
    .bind(&offer.ruleset_digest)
    .fetch_optional(&mut *c)
    .await?;
    let last = sqlx::query_as(
        "SELECT scan_id::text, state, reason FROM nv_code_scans
          WHERE workspace_id = $1::uuid AND asset_id = $2::uuid AND commit_sha = $3 AND state NOT IN ('queued', 'running')
            AND engine_version = $4 AND ruleset = $5 AND ($6::text IS NULL OR ruleset_digest IS NULL OR ruleset_digest = $6)
          ORDER BY requested_at DESC LIMIT 1",
    )
    .bind(&look.workspace_id)
    .bind(&look.asset_id)
    .bind(sha)
    .bind(offer.engine_version)
    .bind(offer.ruleset)
    .bind(&offer.ruleset_digest)
    .fetch_optional(&mut *c)
    .await?;
    let tries = sqlx::query_scalar(
        "SELECT count(*) - LEAST(count(*) FILTER (WHERE state = 'succeeded' AND coverage ->> 'waived' IS DISTINCT FROM 'listed'), $6) FROM nv_code_scans
          WHERE asset_id = $1::uuid AND commit_sha = $2 AND trigger <> 'person' AND requested_at > clock_timestamp() - interval '1 day'
            AND engine_version = $3 AND ruleset = $4 AND ($5::text IS NULL OR ruleset_digest IS NULL OR ruleset_digest = $5)",
    )
    .bind(&look.asset_id)
    .bind(sha)
    .bind(offer.engine_version)
    .bind(offer.ruleset)
    .bind(&offer.ruleset_digest)
    .bind(TRIES_PER_COMMIT)
    .fetch_one(&mut *c)
    .await?;
    Ok(Known {
        succeeded,
        last,
        tries,
    })
}

/// Writes down that the default branch is not where the last look found it,
/// when no push that arrived here names where it is now.
async fn write_move(
    c: &mut sqlx::PgConnection,
    look: &Look,
    head: &Head,
    outcome: &str,
    scan: &str,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO nv_asset_events(event_id, version, workspace_id, asset_id, watch_id, authority_id, authority_epoch, issuer_id, source,
                                     kind, branch, before_sha, after_sha, state, outcome, settled_at, scan_id)
         SELECT gen_random_uuid(), 1, g.workspace_id, g.asset_id, w.watch_id, g.authority_id, g.epoch, g.proof_issuer, 'look', 'branch_moved', $4,
                w.seen_sha, $5, 'settled', $6, clock_timestamp(), $7::uuid
           FROM nv_asset_watches w JOIN nv_asset_grants g ON g.asset_id = w.asset_id AND g.workspace_id = w.workspace_id AND g.state = 'verified'
          WHERE w.watch_id = $1::uuid AND w.workspace_id = $2::uuid AND w.asset_id = $3::uuid AND w.seen_sha <> $5
            AND NOT EXISTS (SELECT 1 FROM nv_asset_events e
                             WHERE e.asset_id = w.asset_id AND e.workspace_id = w.workspace_id AND e.source = 'delivery' AND e.after_sha = $5)",
    )
    .bind(&look.watch_id)
    .bind(&look.workspace_id)
    .bind(&look.asset_id)
    .bind(&head.branch)
    .bind(&head.sha)
    .bind(outcome)
    .bind(scan)
    .execute(&mut *c)
    .await?;
    Ok(())
}

impl AssetStore {
    /// Approves automatic scans of a repository its owner selected, for ninety
    /// days from now. One that stands is approved again and changed in its
    /// place, so what it was told, its last looks and a pause go on. No scan is
    /// touched: one already queued or running goes on.
    ///
    /// # Errors
    ///
    /// Any [`StoreError`].
    #[allow(clippy::too_many_lines)] // one approval's steps, in the order their locks are taken
    pub async fn set_watch(
        &self,
        principal: &str,
        workspace: &str,
        asset_id: &str,
        wish: Wish,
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
                // Held before it is read: a revocation at the same moment ends
                // this watch or is seen by it, and never leaves one behind it.
                admission(c, &w).await?;
                hold_authority(c, &w, &a).await?;
                let now = sqlx::query(AUTHORITY)
                    .bind(&w)
                    .bind(&a)
                    .fetch_optional(&mut *c)
                    .await?;
                // Another workspace's repository is one this owner has not selected.
                let found = now.as_ref().map(authorised).transpose()?;
                if !found.is_some_and(|found| {
                    !found.grant.revoked && found.grant.grantee_principal_id == p
                }) {
                    return Ok(Err(Refused::NotSelected));
                }
                let every = wish.every.map(Every::hours);
                if let Some(row) = live_watch(c, &w, &a).await? {
                    if row.try_get::<bool, _>("standing")? {
                        let same = row.try_get::<bool, _>("on_push")? == wish.on_push
                            && row.try_get::<Option<i32>, _>("every_hours")? == every;
                        // Not before what a failure or a bound has it wait for: approving
                        // again is no way round either.
                        sqlx::query(
                            "UPDATE nv_asset_watches w
                                SET approved_by = $2::uuid, on_push = $3, every_hours = $4, approved_at = now(), expires_at = now() + $5::int4 * interval '1 day',
                                    next_look_at = GREATEST(clock_timestamp(), w.not_before),
                                    last_scheduled_at = GREATEST(w.last_scheduled_at,
                                      (SELECT max(s.finished_at) FROM nv_code_scans s WHERE s.workspace_id = w.workspace_id AND s.asset_id = w.asset_id
                                          AND s.state = 'succeeded' AND s.finished_at > now() - $4::int4 * interval '1 hour'))
                              WHERE w.watch_id = $1::uuid",
                        )
                        .bind(row.try_get::<String, _>("watch_id")?)
                        .bind(&p)
                        .bind(wish.on_push)
                        .bind(every)
                        .bind(APPROVED_DAYS)
                        .execute(&mut *c)
                        .await?;
                        let said = if same { "watch_renewed" } else { "watch_changed" };
                        audit(c, Some(&w), "watch", "allow", said, &k, Some(&p), None, Some(&a)).await?;
                        return Ok(Ok(()));
                    }
                    end_watches(c, std::slice::from_ref(&a), "expired", None, &k).await?;
                }
                let others: i64 = sqlx::query_scalar(
                    "SELECT count(*) FROM nv_asset_watches
                      WHERE workspace_id = $1::uuid AND asset_id <> $2::uuid AND ended_at IS NULL AND expires_at > clock_timestamp()",
                )
                .bind(&w)
                .bind(&a)
                .fetch_one(&mut *c)
                .await?;
                if others >= WATCHES_PER_WORKSPACE {
                    return Ok(Err(Refused::WatchesFull));
                }
                // A schedule counts from the last scan that read the repository, so
                // one just made is not made again at once. A move is one from where
                // the branch was when anyone last asked.
                sqlx::query(
                    "INSERT INTO nv_asset_watches(watch_id, workspace_id, asset_id, approved_by, on_push, every_hours, approved_at, expires_at,
                                                  last_scheduled_at, seen_sha, last_delivery_at)
                     SELECT gen_random_uuid(), r.workspace_id, r.asset_id, $3::uuid, $4, $5, now(), now() + $6::int4 * interval '1 day',
                            (SELECT max(s.finished_at) FROM nv_code_scans s
                              WHERE s.workspace_id = r.workspace_id AND s.asset_id = r.asset_id AND s.state = 'succeeded'
                                AND s.finished_at > now() - $5::int4 * interval '1 hour'),
                            r.head_sha,
                            (SELECT max(b.last_delivery_at) FROM nv_asset_watches b WHERE b.asset_id = r.asset_id AND b.workspace_id = r.workspace_id)
                       FROM nv_asset_repositories r WHERE r.workspace_id = $1::uuid AND r.asset_id = $2::uuid",
                )
                .bind(&w)
                .bind(&a)
                .bind(&p)
                .bind(wish.on_push)
                .bind(every)
                .bind(APPROVED_DAYS)
                .execute(&mut *c)
                .await?;
                audit(c, Some(&w), "watch", "allow", "watch_set", &k, Some(&p), None, Some(&a)).await?;
                Ok(Ok(()))
            })
        })
        .await
    }

    /// Pauses what an owner approved, or resumes it. The approval keeps its
    /// date, and one already as asked is left as it is. No scan is touched.
    ///
    /// # Errors
    ///
    /// [`Refused::NotWatched`] when none stands; any [`StoreError`].
    pub async fn pause_watch(
        &self,
        principal: &str,
        workspace: &str,
        asset_id: &str,
        paused: bool,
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
                admission(c, &w).await?;
                let live = live_watch(c, &w, &a).await?;
                let Some(row) = live else {
                    return Ok(Err(Refused::NotWatched));
                };
                if !row.try_get::<bool, _>("standing")? {
                    return Ok(Err(Refused::NotWatched));
                }
                if row.try_get::<bool, _>("paused")? == paused {
                    return Ok(Ok(()));
                }
                // A look under way settles nothing from here on, and is not charged for
                // it: what it was to wait out is as if it had not begun.
                sqlx::query(
                    "UPDATE nv_asset_watches w
                        SET paused_at = CASE WHEN $2 THEN clock_timestamp() END, look_digest = NULL, look_until = NULL, files_wait_since = NULL,
                            failures = GREATEST(w.failures - CASE WHEN w.look_digest IS NULL THEN 0 ELSE 1 END, 0),
                            not_before = k.wait, next_look_at = GREATEST(clock_timestamp(), k.wait)
                       FROM (SELECT CASE WHEN look_digest IS NULL THEN not_before ELSE last_look_at + $3::int8 * interval '1 second' END AS wait
                               FROM nv_asset_watches WHERE watch_id = $1::uuid) k
                      WHERE w.watch_id = $1::uuid",
                )
                .bind(row.try_get::<String, _>("watch_id")?)
                .bind(paused)
                .bind(REST_SECONDS)
                .execute(&mut *c)
                .await?;
                let said = if paused { "watch_paused" } else { "watch_resumed" };
                audit(c, Some(&w), "watch", "record", said, &k, Some(&p), None, Some(&a)).await?;
                Ok(Ok(()))
            })
        })
        .await
    }

    /// Ends what an owner approved; one that is over already is left as it is.
    /// No scan is touched.
    ///
    /// # Errors
    ///
    /// [`Refused::Unknown`] for a repository this workspace does not hold; any
    /// [`StoreError`].
    pub async fn end_watch(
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
        self.transact(
            Scope::Owner {
                principal,
                workspace,
            },
            move |c| {
                Box::pin(async move {
                    if !holds_asset(c, &w, &a).await? {
                        return Ok(Err(Refused::Unknown));
                    }
                    // An approval being made at this moment is made first, and ended.
                    admission(c, &w).await?;
                    if live_watch(c, &w, &a).await?.is_some() {
                        end_watches(c, std::slice::from_ref(&a), "owner", Some(&p), &k).await?;
                    }
                    Ok(Ok(()))
                })
            },
        )
        .await
    }

    /// What the workspace follows: for each repository the latest approval,
    /// one that ended included, so that its owner is told why it stopped.
    ///
    /// # Errors
    ///
    /// Any [`StoreError`].
    pub async fn watches(&self, principal: &str, workspace: &str) -> Outcome<Vec<WatchView>> {
        let w = workspace.to_owned();
        self.snapshot(Scope::Owner { principal, workspace }, move |c| {
            Box::pin(async move {
                let rows = sqlx::query(sqlx::AssertSqlSafe(format!(
                    "SELECT w.asset_id::text, r.full_name, r.default_branch, w.on_push, w.every_hours,
                            CASE WHEN w.ended_at IS NOT NULL OR w.expires_at <= now() THEN 'ended' WHEN w.paused_at IS NOT NULL THEN 'paused' ELSE 'active' END AS state,
                            CASE WHEN w.ended_at IS NULL AND w.expires_at <= now() THEN 'expired' ELSE w.ended_reason END AS ended_reason,
                            to_char(CASE WHEN w.ended_at IS NULL AND w.expires_at <= now() THEN w.expires_at ELSE w.ended_at END AT TIME ZONE 'UTC', {TIME}) AS ended_text,
                            to_char(w.approved_at AT TIME ZONE 'UTC', {TIME}) AS approved_text,
                            to_char(w.expires_at AT TIME ZONE 'UTC', {TIME}) AS expires_text,
                            -- One still held after its time was lost with its plane; one under way has said nothing yet.
                            to_char(CASE WHEN w.look_until <= now() THEN w.look_until ELSE w.settled_at END AT TIME ZONE 'UTC', {TIME}) AS looked_text,
                            CASE WHEN w.look_until <= now() THEN 'look_lost' ELSE w.last_outcome END AS last_outcome,
                            w.failures - CASE WHEN w.look_until > now() THEN 1 ELSE 0 END AS failures,
                            -- On a schedule alone, the hour after a scan only asks whether it is owed again.
                            to_char(CASE WHEN w.ended_at IS NOT NULL OR w.expires_at <= now() OR w.paused_at IS NOT NULL OR live.scan_id IS NOT NULL THEN NULL
                                         WHEN w.on_push OR w.last_scheduled_at IS NULL OR {owed} THEN w.next_look_at
                                         ELSE GREATEST(w.next_look_at, w.last_scheduled_at + w.every_hours * interval '1 hour') END AT TIME ZONE 'UTC', {TIME}) AS next_text,
                            to_char(w.last_delivery_at AT TIME ZONE 'UTC', {TIME}) AS delivered_text,
                            (SELECT count(*) FROM nv_asset_events e WHERE e.watch_id = w.watch_id AND e.state = 'pending') AS pending,
                            live.scan_id::text AS live_scan
                       FROM (SELECT DISTINCT ON (asset_id) * FROM nv_asset_watches WHERE workspace_id = $1::uuid
                              ORDER BY asset_id, ended_at IS NULL DESC, approved_at DESC) w
                       JOIN nv_asset_repositories r ON r.asset_id = w.asset_id AND r.workspace_id = w.workspace_id
                       LEFT JOIN nv_code_scans live ON live.asset_id = w.asset_id AND live.state IN ('queued', 'running')
                      ORDER BY r.full_name, w.asset_id",
                    owed = owed()
                )))
                .bind(&w)
                .fetch_all(&mut *c)
                .await?;
                Ok(Ok(rows.iter().map(view_of).collect::<Result<Vec<_>, _>>()?))
            })
        })
        .await
    }

    /// The latest changes at the provider that a repository's approvals took
    /// in, the last [`EVENTS_SHOWN`] of the ninety days they are kept.
    ///
    /// # Errors
    ///
    /// [`Refused::Unknown`] for a repository this workspace does not hold; any
    /// [`StoreError`].
    pub async fn watch_events(
        &self,
        principal: &str,
        workspace: &str,
        asset_id: &str,
    ) -> Outcome<Vec<EventView>> {
        let (w, a) = (workspace.to_owned(), asset_id.to_owned());
        self.snapshot(Scope::Owner { principal, workspace }, move |c| {
            Box::pin(async move {
                if !holds_asset(c, &w, &a).await? {
                    return Ok(Err(Refused::Unknown));
                }
                let rows = sqlx::query(sqlx::AssertSqlSafe(format!(
                    "SELECT e.event_id::text, e.source, e.branch, e.before_sha, e.after_sha, e.state, e.outcome, e.scan_id::text,
                            to_char(e.occurred_at AT TIME ZONE 'UTC', {TIME}) AS occurred_text,
                            to_char(e.received_at AT TIME ZONE 'UTC', {TIME}) AS received_text,
                            to_char(e.settled_at AT TIME ZONE 'UTC', {TIME}) AS settled_text
                       FROM nv_asset_watches w JOIN nv_asset_events e ON e.watch_id = w.watch_id
                      WHERE w.workspace_id = $1::uuid AND w.asset_id = $2::uuid
                      ORDER BY e.received_at DESC, e.event_id LIMIT $3"
                )))
                .bind(&w)
                .bind(&a)
                .bind(EVENTS_SHOWN)
                .fetch_all(&mut *c)
                .await?;
                let events = rows
                    .iter()
                    .map(|row| {
                        Ok(EventView {
                            event_id: row.try_get("event_id")?,
                            source: row.try_get("source")?,
                            branch: row.try_get("branch")?,
                            before: row.try_get("before_sha")?,
                            after: row.try_get("after_sha")?,
                            occurred_at: row.try_get("occurred_text")?,
                            received_at: row.try_get("received_text")?,
                            state: row.try_get("state")?,
                            outcome: row.try_get("outcome")?,
                            settled_at: row.try_get("settled_text")?,
                            scan_id: row.try_get("scan_id")?,
                        })
                    })
                    .collect::<Result<Vec<_>, sqlx::Error>>()?;
                Ok(Ok(events))
            })
        })
        .await
    }

    /// Writes down a push to a branch somebody here follows, and has it looked
    /// at soon; one that nobody follows leaves no trace. The connection is not
    /// touched: a push narrows nothing, and a busy repository must not make
    /// its own verifications stale. While a migration runs it is refused at
    /// once rather than kept waiting: it is the delivery that may be lost, for
    /// the branch is looked at every hour anyway, and those that end an access
    /// need the connections of the pool.
    ///
    /// # Errors
    ///
    /// Any [`StoreError`].
    pub async fn take_push(&self, push: &Push<'_>) -> Result<Taken, StoreError> {
        // A branch deleted leaves nothing to look at.
        let (Ok(repository), Some(_)) = (push.moved.repository.parse::<i64>(), &push.moved.after)
        else {
            return Ok(Taken::Unwatched);
        };
        let installation =
            i64::try_from(push.installation).map_err(|_| StoreError::Configuration)?;
        let (issuer, delivery, digest, moved) = (
            push.issuer.to_owned(),
            push.delivery.to_owned(),
            push.digest.to_owned(),
            push.moved.clone(),
        );
        self.transact(Scope::System, move |c| {
            Box::pin(async move {
                let watched = sqlx::query(
                    "SELECT w.watch_id::text, w.workspace_id::text, w.asset_id::text
                       FROM nv_asset_connections n
                       JOIN nv_asset_repositories r ON r.connection_id = n.connection_id AND r.workspace_id = n.workspace_id
                       JOIN nv_asset_watches w ON w.asset_id = r.asset_id AND w.workspace_id = r.workspace_id
                      WHERE n.issuer_id = $1 AND n.installation_id = $2 AND n.state <> 'revoked'
                        AND r.provider_repository_id = $3 AND r.presence = 'listed' AND r.default_branch = $4
                        AND w.ended_at IS NULL AND w.paused_at IS NULL AND w.on_push AND w.expires_at > clock_timestamp()
                        FOR NO KEY UPDATE OF w",
                )
                .bind(&issuer)
                .bind(installation)
                .bind(repository)
                .bind(&moved.branch)
                .fetch_optional(&mut *c)
                .await?;
                let Some(row) = watched else {
                    return Ok(Ok(Taken::Unwatched));
                };
                let watch: String = row.try_get("watch_id")?;
                let written = sqlx::query(
                    "INSERT INTO nv_asset_events(event_id, version, workspace_id, asset_id, watch_id, authority_id, authority_epoch, issuer_id, source,
                                                 delivery_id, payload_digest, kind, branch, before_sha, after_sha, occurred_at, state)
                     SELECT gen_random_uuid(), 1, $2::uuid, $3::uuid, $1::uuid, g.authority_id, g.epoch, $4, 'delivery', $5, $6, 'branch_moved', $7, $8, $9,
                            timestamptz 'epoch' + $10::int8 * interval '1 microsecond', 'pending'
                       FROM nv_asset_grants g WHERE g.asset_id = $3::uuid AND g.workspace_id = $2::uuid AND g.state = 'verified'
                     ON CONFLICT DO NOTHING",
                )
                .bind(&watch)
                .bind(row.try_get::<String, _>("workspace_id")?)
                .bind(row.try_get::<String, _>("asset_id")?)
                .bind(&issuer)
                .bind(&delivery)
                .bind(&digest)
                .bind(&moved.branch)
                .bind(&moved.before)
                .bind(&moved.after)
                .bind(moved.occurred_at.map(Instant::micros))
                .execute(&mut *c)
                .await?
                .rows_affected();
                if written == 0 {
                    return Ok(Ok(Taken::Duplicate));
                }
                sqlx::query(
                    "UPDATE nv_asset_watches
                        SET last_delivery_at = clock_timestamp(),
                            next_look_at = GREATEST(not_before, LEAST(next_look_at, clock_timestamp() + $2::int8 * interval '1 second'))
                      WHERE watch_id = $1::uuid",
                )
                .bind(&watch)
                .bind(BURST_SECONDS)
                .execute(&mut *c)
                .await?;
                Ok(Ok(Taken::Fresh))
            })
        })
        .await?
        .map_err(|_| StoreError::Unavailable)
    }

    /// At most `limit` repositories whose branch is to be looked at now, one
    /// for each workspace that has no look under way, the one due longest
    /// first: what is put off goes behind what waits already, so nobody's
    /// waiting keeps another from being looked at. A repository whose scan is
    /// queued or running waits for it. A suggestion, read under no lock:
    /// [`Self::begin_look`] decides.
    ///
    /// # Errors
    ///
    /// Any [`StoreError`].
    pub async fn due_looks(&self, limit: i64) -> Outcome<Vec<Due>> {
        self.snapshot(Scope::System, move |c| {
            Box::pin(async move {
                let rows = sqlx::query(
                    "SELECT d.watch_id::text, d.workspace_id::text, d.asset_id::text FROM (
                       SELECT DISTINCT ON (w.workspace_id) w.watch_id, w.workspace_id, w.asset_id, w.next_look_at
                         FROM nv_asset_watches w
                        WHERE w.ended_at IS NULL AND w.paused_at IS NULL AND w.next_look_at <= now()
                          AND NOT EXISTS (SELECT 1 FROM nv_asset_watches o WHERE o.workspace_id = w.workspace_id AND o.look_until > now())
                          AND NOT EXISTS (SELECT 1 FROM nv_code_scans s WHERE s.asset_id = w.asset_id AND s.state IN ('queued', 'running'))
                        ORDER BY w.workspace_id, w.next_look_at, w.watch_id) d
                      ORDER BY d.next_look_at, d.watch_id
                      LIMIT $1",
                )
                .bind(limit)
                .fetch_all(&mut *c)
                .await?;
                let due = rows
                    .iter()
                    .map(|row| {
                        Ok(Due {
                            watch_id: row.try_get("watch_id")?,
                            workspace_id: row.try_get("workspace_id")?,
                            asset_id: row.try_get("asset_id")?,
                        })
                    })
                    .collect::<Result<Vec<_>, sqlx::Error>>()?;
                Ok(Ok(due))
            })
        })
        .await
    }

    /// Reserves a look at a repository's branch, and charges it: until it is
    /// settled the next is as far off as after a failure. None when it is not
    /// due after all, when another of the workspace is under way, when there is
    /// nothing to look for yet (a schedule alone, before its time) or no room
    /// for the scan it could lead to (it waits, and nobody is asked), or when
    /// the approval is over: its ninety days have passed, or who gave it is no
    /// longer the owner.
    ///
    /// # Errors
    ///
    /// Any [`StoreError`].
    #[allow(clippy::too_many_lines)] // one reservation's steps, each beside what it reads
    pub async fn begin_look(
        &self,
        due: &Due,
        digest: &str,
        correlation: &str,
    ) -> Outcome<Option<Look>> {
        let (due, digest, k) = (due.clone(), digest.to_owned(), correlation.to_owned());
        self.transact(Scope::System, move |c| {
            Box::pin(async move {
                let (w, a) = (due.workspace_id.as_str(), due.asset_id.as_str());
                // One look of a workspace is begun at a time, by every plane there is.
                admission(c, w).await?;
                let Some(row) = sqlx::query(
                    "SELECT approved_by::text, failures, expires_at > clock_timestamp() AS standing
                       FROM nv_asset_watches w
                      WHERE watch_id = $1::uuid AND workspace_id = $2::uuid AND asset_id = $3::uuid
                        AND ended_at IS NULL AND paused_at IS NULL AND next_look_at <= clock_timestamp()
                        AND NOT EXISTS (SELECT 1 FROM nv_asset_watches o WHERE o.workspace_id = $2::uuid AND o.look_until > clock_timestamp())
                        FOR NO KEY UPDATE",
                )
                .bind(&due.watch_id)
                .bind(w)
                .bind(a)
                .fetch_optional(&mut *c)
                .await?
                else {
                    return Ok(Ok(None));
                };
                let approver: String = row.try_get("approved_by")?;
                let over = if !row.try_get::<bool, _>("standing")? {
                    Some("expired")
                } else if standing(c, w, &approver).await?.as_deref() != Some("owner") {
                    Some("approver_not_owner")
                } else {
                    None
                };
                if let Some(reason) = over {
                    end_watches(c, std::slice::from_ref(&due.asset_id), reason, None, &k).await?;
                    return Ok(Ok(None));
                }
                // Read once the row is held: a push it waited for has been written down.
                let why = sqlx::query(sqlx::AssertSqlSafe(format!(
                    "SELECT on_push, EXISTS (SELECT 1 FROM nv_asset_events e WHERE e.watch_id = w.watch_id AND e.state = 'pending') AS pushed,
                            COALESCE(every_hours IS NOT NULL
                                     AND (last_scheduled_at IS NULL OR last_scheduled_at + every_hours * interval '1 hour' <= clock_timestamp()), false) AS scheduled,
                            {} AS owed,
                            failures = 0 OR verified_at IS NULL OR verified_at < clock_timestamp() - interval '1 day' AS may_verify
                       FROM nv_asset_watches w WHERE watch_id = $1::uuid",
                    owed()
                )))
                .bind(&due.watch_id)
                .fetch_one(&mut *c)
                .await?;
                // A schedule first: its scan answers what was pushed too.
                let trigger = if why.try_get::<bool, _>("scheduled")? || why.try_get::<bool, _>("owed")? {
                    Trigger::Schedule
                } else if !why.try_get::<bool, _>("on_push")? {
                    // Followed on a schedule alone: the branch may move, or may have been
                    // pushed to while pushes counted, and that is no reason now.
                    sqlx::query(
                        "UPDATE nv_asset_watches SET next_look_at = last_scheduled_at + every_hours * interval '1 hour', look_digest = NULL, look_until = NULL
                          WHERE watch_id = $1::uuid",
                    )
                    .bind(&due.watch_id)
                    .execute(&mut *c)
                    .await?;
                    return Ok(Ok(None));
                } else if why.try_get::<bool, _>("pushed")? {
                    Trigger::Push
                } else {
                    Trigger::CatchUp
                };
                if let Some((until, for_files)) = full_until(c, w, a, true).await? {
                    sqlx::query(
                        "UPDATE nv_asset_watches SET last_outcome = 'no_room', settled_at = COALESCE(look_until, settled_at), look_digest = NULL, look_until = NULL,
                                files_wait_since = CASE WHEN $3 THEN COALESCE(files_wait_since, clock_timestamp()) END,
                                not_before = timestamptz 'epoch' + $2::int8 * interval '1 microsecond',
                                next_look_at = timestamptz 'epoch' + $2::int8 * interval '1 microsecond'
                          WHERE watch_id = $1::uuid",
                    )
                    .bind(&due.watch_id)
                    .bind(until.micros())
                    .bind(for_files)
                    .execute(&mut *c)
                    .await?;
                    return Ok(Ok(None));
                }
                let failures = row.try_get::<i32, _>("failures")?.saturating_add(1);
                let covers: i64 = sqlx::query_scalar(
                    "UPDATE nv_asset_watches w
                        SET files_wait_since = NULL,
                            -- One still held here was lost with its plane, and is told of as that.
                            last_outcome = CASE WHEN w.look_digest IS NULL THEN w.last_outcome ELSE 'look_lost' END,
                            settled_at = CASE WHEN w.look_digest IS NULL THEN w.settled_at ELSE w.look_until END,
                            look_digest = $2, look_until = k.at + $3::int8 * interval '1 second', last_look_at = k.at, failures = $4,
                            not_before = k.at + $5::int8 * interval '1 second', next_look_at = k.at + $5::int8 * interval '1 second'
                       FROM (SELECT clock_timestamp() AS at) k
                      WHERE w.watch_id = $1::uuid
                  RETURNING (extract(epoch FROM k.at) * 1000000)::int8",
                )
                .bind(&due.watch_id)
                .bind(&digest)
                .bind(LOOK_SECONDS)
                .bind(failures)
                .bind(backoff(failures))
                .fetch_one(&mut *c)
                .await?;
                Ok(Ok(Some(Look {
                    workspace_id: due.workspace_id,
                    asset_id: due.asset_id,
                    approved_by: approver,
                    trigger,
                    may_verify: why.try_get("may_verify")?,
                    watch_id: due.watch_id,
                    digest,
                    covers: Instant::from_micros(covers),
                })))
            })
        })
        .await
    }

    /// Settles a look with where the provider says the branch is. Everything
    /// it stands on is held and read again: the watch, the authority as
    /// `judge` reads it, the room for a scan, and last the approver's
    /// standing. The scan it leads to reads `head`, and names the approval,
    /// the push or schedule it exists for, and nobody as who asked for it. What
    /// was received after the look began waits for the next.
    ///
    /// # Errors
    ///
    /// [`Refused::Changed`] when the look no longer holds its watch, or
    /// [`Refused::NotOwner`] when its approver is no longer the owner: nothing
    /// is written. Any [`StoreError`].
    #[allow(clippy::too_many_lines)] // one settlement's steps, in the order their locks are taken
    pub async fn settle_look<J>(
        &self,
        look: Look,
        head: Head,
        offer: Offer,
        judge: J,
        correlation: &str,
    ) -> Outcome<Settled>
    where
        J: FnOnce(Option<&Authorised>) -> Result<(), &'static str> + Send + 'static,
    {
        let k = correlation.to_owned();
        self.transact(Scope::System, move |c| {
            Box::pin(async move {
                let (w, a) = (look.workspace_id.as_str(), look.asset_id.as_str());
                admission(c, w).await?;
                hold_authority(c, w, a).await?;
                if !held(c, &look).await? {
                    return Ok(Err(Refused::Changed));
                }
                let now = sqlx::query(AUTHORITY)
                    .bind(w)
                    .bind(a)
                    .fetch_optional(&mut *c)
                    .await?;
                let now = now.as_ref().map(authorised).transpose()?;
                if let Err(reason) = judge(now.as_ref()) {
                    failed(c, &look, reason, false, &k).await?;
                    return Ok(Ok(Settled::Refused(reason)));
                }
                let stands = (offer.authority_id.as_str(), offer.authority_epoch);
                keep_head(c, [w, a], stands, [&head.branch, &head.sha], Asked::At(look.covers)).await?;
                // Read under the admission's lock: no scan is queued beside this.
                let under_way: Option<String> = sqlx::query_scalar(
                    "SELECT scan_id::text FROM nv_code_scans WHERE asset_id = $1::uuid AND state IN ('queued', 'running')",
                )
                .bind(a)
                .fetch_optional(&mut *c)
                .await?;
                let decision = if under_way.is_some() {
                    Decision::Later("scan_under_way")
                } else {
                    decide(look.trigger, known(c, &look, &head.sha, &offer).await?)
                };
                let decision = match decision {
                    Decision::Scan if full_until(c, w, a, false).await?.is_some() => Decision::Later("no_room"),
                    other => other,
                };
                let (settled, outcome, scan) = match decision {
                    Decision::Later(why) => {
                        rest(c, &look.watch_id, &Next { outcome: why, seen: None, soon: true, scheduled: false }).await?;
                        return Ok(Ok(Settled::Later(why)));
                    }
                    Decision::Nothing(why, scan) => (Settled::Nothing(why), why, scan),
                    Decision::Scan => {
                        let key = format!("look:{}", look.digest);
                        let new = NewScan {
                            workspace: w,
                            asset: a,
                            authority: &offer.authority_id,
                            epoch: offer.authority_epoch,
                            requested_by: &look.approved_by,
                            key: &key,
                            commit: &head.sha,
                            engine_version: offer.engine_version,
                            ruleset: offer.ruleset,
                            budget: offer.budget,
                            trigger: look.trigger.as_str(),
                            watch: Some(&look.watch_id),
                        };
                        let Some(scan) = insert_scan(c, &new).await? else {
                            return Err(sqlx::Error::RowNotFound);
                        };
                        // No actor: nobody asked for this scan, whoever approved it.
                        sqlx::query(
                            "INSERT INTO nv_asset_audit(audit_id, workspace_id, at, stage, decision, reason, correlation_id, authority_id, asset_id, job_id)
                             VALUES (gen_random_uuid(), $1::uuid, clock_timestamp(), 'admission', 'allow', $2, $3, $4::uuid, $5::uuid, $6::uuid)",
                        )
                        .bind(w)
                        .bind(look.trigger.admitted())
                        .bind(&k)
                        .bind(&offer.authority_id)
                        .bind(a)
                        .bind(&scan)
                        .execute(&mut *c)
                        .await?;
                        (Settled::Scan(scan.clone()), "scan_queued", scan)
                    }
                };
                let answered = settle_events(c, &look.watch_id, Some(look.covers), outcome, Some(&scan)).await?;
                if answered == 0 {
                    write_move(c, &look, &head, outcome, &scan).await?;
                }
                let next = Next {
                    outcome,
                    seen: Some(&head.sha),
                    soon: false,
                    scheduled: look.trigger == Trigger::Schedule,
                };
                rest(c, &look.watch_id, &next).await?;
                // Last, after the scan that refers to the approver: a suspension
                // holds their row while it waits for this lock (040).
                if standing(c, w, &look.approved_by).await?.as_deref() != Some("owner") {
                    return Ok(Err(Refused::NotOwner));
                }
                Ok(Ok(settled))
            })
        })
        .await
    }

    /// Ends a look that could not be made, and says why, and whether it had the
    /// connection verified. It keeps what it was charged: the next is that much
    /// later.
    ///
    /// # Errors
    ///
    /// [`Refused::Changed`] when the look no longer holds its watch; any
    /// [`StoreError`].
    pub async fn fail_look(
        &self,
        look: Look,
        reason: &'static str,
        verified: bool,
        correlation: &str,
    ) -> Outcome<()> {
        let k = correlation.to_owned();
        self.transact(Scope::System, move |c| {
            Box::pin(async move {
                if !held(c, &look).await? {
                    return Ok(Err(Refused::Changed));
                }
                failed(c, &look, reason, verified, &k).await?;
                Ok(Ok(()))
            })
        })
        .await
    }

    /// Ends the approvals that are over, paused ones too: past their date, or
    /// their approver suspended. And lets go of what is kept for a time only:
    /// events of more than ninety days, and the listings of automatic scans
    /// that are no longer among the two an asset's changes are read from. A
    /// scan says its listing is going before the first of it is, and that it is
    /// gone when nothing of it is left. A bounded part at each call; several
    /// planes may call at once.
    ///
    /// # Errors
    ///
    /// Any [`StoreError`].
    pub async fn tidy_watches(&self, correlation: &str) -> Result<Tidied, StoreError> {
        let k = correlation.to_owned();
        self.transact(Scope::System, move |c| {
            Box::pin(async move {
                // Those another transaction holds are left for the next call, and are waited for by none.
                let over: Vec<(String, bool)> = sqlx::query_as(
                    "SELECT w.asset_id::text, w.expires_at <= clock_timestamp()
                       FROM nv_asset_watches w JOIN nv_identity_principals p ON p.principal_id = w.approved_by
                      WHERE w.ended_at IS NULL AND (w.expires_at <= clock_timestamp() OR p.status <> 'active')
                      ORDER BY w.expires_at LIMIT $1 FOR NO KEY UPDATE OF w SKIP LOCKED",
                )
                .bind(i64::try_from(AT_ONCE).unwrap_or(i64::MAX))
                .fetch_all(&mut *c)
                .await?;
                for (asset, expired) in &over {
                    let reason = if *expired { "expired" } else { "approver_not_owner" };
                    end_watches(c, std::slice::from_ref(asset), reason, None, &k).await?;
                }
                let events = sqlx::query(
                    "DELETE FROM nv_asset_events WHERE event_id IN (
                       SELECT event_id FROM nv_asset_events WHERE received_at < now() - $1::int4 * interval '1 day' ORDER BY received_at LIMIT $2)",
                )
                .bind(EVENT_DAYS)
                .bind(i64::try_from(EVENTS_AT_ONCE).unwrap_or(i64::MAX))
                .execute(&mut *c)
                .await?
                .rows_affected();
                // Which two are compared is `changes.rs`'s order.
                let begun = sqlx::query(
                    "UPDATE nv_code_scans SET listing = 'dropping' WHERE scan_id IN (
                       SELECT s.scan_id FROM nv_code_scans s
                        WHERE s.trigger <> 'person' AND s.listing = 'kept' AND s.finished_at IS NOT NULL
                          AND (s.state <> 'succeeded'
                               OR (SELECT count(*) FROM nv_code_scans n
                                    WHERE n.workspace_id = s.workspace_id AND n.asset_id = s.asset_id AND n.state = 'succeeded'
                                      AND (n.finished_at > s.finished_at OR n.finished_at = s.finished_at AND n.scan_id < s.scan_id)) >= 2)
                        ORDER BY s.finished_at LIMIT $1)",
                )
                .bind(i64::try_from(AT_ONCE).unwrap_or(i64::MAX))
                .execute(&mut *c)
                .await?
                .rows_affected();
                let files = sqlx::query(
                    "DELETE FROM nv_code_scan_files WHERE (scan_id, path) IN (
                       SELECT f.scan_id, f.path FROM nv_code_scans s JOIN nv_code_scan_files f ON f.scan_id = s.scan_id
                        WHERE s.trigger <> 'person' AND s.listing = 'dropping' LIMIT $1)",
                )
                .bind(i64::try_from(FILES_AT_ONCE).unwrap_or(i64::MAX))
                .execute(&mut *c)
                .await?
                .rows_affected();
                // Not by how many went: two planes that choose the same rows each count
                // only their own, and neither may say of what is left that it is gone.
                sqlx::query(
                    "UPDATE nv_code_scans s SET listing = 'dropped' WHERE s.trigger <> 'person' AND s.listing = 'dropping'
                        AND NOT EXISTS (SELECT 1 FROM nv_code_scan_files f WHERE f.scan_id = s.scan_id)",
                )
                .execute(&mut *c)
                .await?;
                Ok(Ok(Tidied {
                    gone: events.saturating_add(files),
                    more: events >= EVENTS_AT_ONCE || files >= FILES_AT_ONCE || begun >= AT_ONCE || u64::try_from(over.len()).is_ok_and(|n| n >= AT_ONCE),
                }))
            })
        })
        .await?
        .map_err(|_| StoreError::Unavailable)
    }
}

#[cfg(test)]
mod tests {
    use super::{Decision, ITS_OWN, Known, TRIES_PER_COMMIT, Trigger, backoff, decide};

    fn known(succeeded: bool, last: Option<(&str, &str)>, tries: i64) -> Known {
        Known {
            succeeded: succeeded.then(|| "read".to_owned()),
            last: last
                .map(|(state, reason)| ("last".to_owned(), state.to_owned(), reason.to_owned())),
            tries,
        }
    }

    #[test]
    fn a_commit_is_scanned_until_it_is_read_and_left_alone_only_for_its_own_sake() {
        for trigger in [Trigger::Push, Trigger::CatchUp] {
            assert_eq!(decide(trigger, known(false, None, 0)), Decision::Scan);
            assert_eq!(
                decide(trigger, known(true, Some(("failed", "worker_failed")), 1)),
                Decision::Nothing("no_new_commit", "read".to_owned())
            );
            assert_eq!(
                decide(trigger, known(false, Some(("cancelled", "cancelled")), 0)),
                Decision::Nothing("cancelled", "last".to_owned())
            );
            for own in ITS_OWN {
                assert_eq!(
                    decide(
                        trigger,
                        known(false, Some(("failed", own)), TRIES_PER_COMMIT)
                    ),
                    Decision::Nothing("cannot_be_scanned", "last".to_owned())
                );
            }
            for (state, reason) in [
                ("fenced", "authority_changed"),
                ("fenced", "proof_stale"),
                ("failed", "source_unavailable"),
                ("failed", "worker_failed"),
                ("failed", "attempts_spent"),
                ("failed", "time_budget"),
            ] {
                assert_eq!(
                    decide(trigger, known(false, Some((state, reason)), 1)),
                    Decision::Scan,
                    "{reason} says nothing of the commit"
                );
                assert_eq!(
                    decide(
                        trigger,
                        known(false, Some((state, reason)), TRIES_PER_COMMIT)
                    ),
                    Decision::Nothing("tried_too_often", "last".to_owned())
                );
            }
        }
    }

    #[test]
    fn a_schedule_always_scans() {
        for state in [
            known(true, None, 9),
            known(false, Some(("cancelled", "cancelled")), 9),
            known(false, Some(("failed", "engine_error")), 9),
        ] {
            assert_eq!(decide(Trigger::Schedule, state), Decision::Scan);
        }
    }

    #[test]
    fn a_look_that_keeps_failing_is_made_less_often_and_never_given_up() {
        let waits: Vec<i64> = (1..=10).map(backoff).collect();
        assert_eq!(
            waits,
            [60, 120, 240, 480, 960, 1920, 3600, 3600, 3600, 3600]
        );
        assert_eq!((backoff(0), backoff(i32::MAX)), (60, 3600));
    }
}
